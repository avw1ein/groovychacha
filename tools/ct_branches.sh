#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The disassembly gate (TESTING.md section 5). Counts the conditional branches of every
# function of a built binary that handles secrets, prints them as a report, and fails if a function
# that must be free of them has one, or if a function of the phrase normaliser holds a division
# instruction (a division takes a time that depends on its operands on many CPUs, and Valgrind does
# not see that). Whether a branch depends on a secret cannot be seen in the
# disassembly (a loop over a public length branches, and so does any bounds check), so only the
# functions listed in MUST_BE_BRANCHFREE are enforced; the rest is for the reader, and
# test/ct_valgrind.cpp is the check that sees data.
#
#   tools/ct_branches.sh <binary>
#
# With SHA512=ON in the environment (a build that has the code with the SHA-512 instructions) it also fails
# if the binary has no such instruction, or has one in a function outside that code, where a CPU without them
# would reach it.
#
# x86-64 (jcc except jmp; div, idiv) and arm64 (b.cond, cbz, cbnz, tbz, tbnz; udiv, sdiv). Needs objdump
# for the binary's architecture (OBJDUMP in the environment names it); where it has none the script says
# so and succeeds.
set -eu
BIN=${1:?usage: ct_branches.sh binary}

# Mangled names of functions that must not contain a conditional branch.
MUST_BE_BRANCHFREE="_Z9hex_digith"
# What the report covers, as extended regular expressions on the mangled names.
# The functions of src/text.cpp that work on a phrase: none of them may divide. Those of its unnamed
# namespace have an L in their name with gcc and none with clang.
NO_DIVISION='canonical_phrase|phrase_scan|ct_sort|merge_exchange|_Z9normalizeR|N_1L?9decomposeE|N_1L?7composeE|N_1L?15combining_classE|N_1L?9ignorableE|N_1L?4foldE|N_1L?6encodeE|N_1L?6gatherE|N_1L?6div588E|N_1L?5div28E|N_1L?5sel64E|N_1L?6beforeE'
REPORT="chacha20|Sha512|sha512_|Hmac512|Blake2b|blake2b_long|ct_equal|hex_digit|GroovyChaChaCipher|pad64|derive_keys|$NO_DIVISION"

OBJDUMP=${OBJDUMP:-objdump}
if ! command -v "$OBJDUMP" >/dev/null 2>&1; then echo "ct_branches: no objdump, nothing checked"; exit 0; fi
DUMP=$("$OBJDUMP" -d --no-show-raw-insn -w "$BIN" 2>&1) || true
if ! grep -q '^[0-9a-f]* <' <<<"$DUMP"; then echo "ct_branches: objdump cannot read this binary, nothing checked"; exit 0; fi

COUNTS=$(awk '
  /^[0-9a-f]+ <.*>:$/ { fn = $2; gsub(/[<>:]/, "", fn); count[fn] = 0; insns[fn] = 0; divs[fn] = 0; sha[fn] = 0; next }
  fn != "" && /^ +[0-9a-f]+:/ {
    insns[fn]++
    op = $2
    if (op ~ /^(b\.[a-z]+|cbz|cbnz|tbz|tbnz)$/ || (op ~ /^j[a-z]+$/ && op != "jmp")) count[fn]++
    if (op ~ /^(div|idiv)[bwlq]?$/ || op ~ /^(udiv|sdiv)$/) divs[fn]++
    if (op ~ /^v?sha512/) sha[fn]++
  }
  END { for (f in count) printf "%d %d %s %d %d\n", count[f], insns[f], f, divs[f], sha[f] }
' <<<"$DUMP" | sort -k3)

printf '%-8s %-8s %-9s %s\n' branches insns divisions function
awk -v re="$REPORT" '$3 ~ re { printf "%-8d %-8d %-9d %s\n", $1, $2, $4, $3 }' <<<"$COUNTS"

status=0
for f in $MUST_BE_BRANCHFREE; do
  line=$(awk -v f="$f" '$3 == f' <<<"$COUNTS")
  if [ -z "$line" ]; then echo "ct_branches: $f is not in the binary (inlined or renamed?); not checked"; continue; fi
  n=${line%% *}
  if [ "$n" != 0 ]; then echo "FAIL: $f has $n conditional branches and must have none"; status=1; fi
done
# The normaliser: no division in any of its functions. The control is the rest of the binary, which
# divides somewhere; if no division is seen at all, the rule has seen nothing. The names of the
# division instructions are known for x86-64 and arm64 only.
checked=$(awk -v re="$NO_DIVISION" '$3 ~ re' <<<"$COUNTS" | wc -l)
total=$(awk '{ n += $4 } END { print n + 0 }' <<<"$COUNTS")
divisions="the $checked functions of the phrase normaliser hold no division"
if ! grep -m1 'file format' <<<"$DUMP" | grep -Eq 'x86-64|aarch64'; then
  echo "ct_branches: the division instructions of this architecture are not known, the normaliser is not checked for them"
  divisions="the phrase normaliser was not checked for divisions"
else
  if [ "$checked" = 0 ]; then echo "FAIL: no function of the phrase normaliser is in the binary (renamed?)"; status=1; fi
  if [ "$total" = 0 ]; then echo "FAIL: no division instruction is seen anywhere in the binary, so the rule for the normaliser is blind"; status=1; fi
  awk -v re="$NO_DIVISION" '$3 ~ re && $4 > 0 { printf "FAIL: %s has %d division instructions and must have none\n", $3, $4; bad = 1 } END { exit bad }' <<<"$COUNTS" || status=1
fi
if [ "${SHA512:-OFF}" = ON ]; then
  inside=$(awk '$3 ~ /sha512_/ { n += $5 } END { print n + 0 }' <<<"$COUNTS")
  if [ "$inside" = 0 ]; then echo "FAIL: the binary holds no SHA-512 instruction, and its build should have them (or this objdump does not know them)"; status=1; fi
  awk '$5 > 0 && $3 !~ /sha512_/ { printf "FAIL: %s holds SHA-512 instructions, outside the code for the CPUs that have them\n", $3; bad = 1 } END { exit bad }' <<<"$COUNTS" || status=1
  [ "$status" = 0 ] && echo "ok: the $inside SHA-512 instructions are in the code for the CPUs that have them only"
fi
[ "$status" = 0 ] && echo "ok: the functions that must be free of conditional branches are, and $divisions"
exit $status
