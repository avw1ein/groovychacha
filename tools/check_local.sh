#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The local check list of TESTING.md section 1, as parallel as the machine allows. Every build has a
# directory of its own under build/ and runs as one pipeline: configure, build (Ninja), then its tests.
# All pipelines run at once. The compile jobs are shared out over the threads of the machine; the
# test runs that derive keys from a phrase (2 GiB of Argon2 each) wait for a memory token, so that
# no more of them run at once than the free memory holds. The timing test runs last and alone, on an
# otherwise idle machine. Each build writes build/check/<name>.log; one line per build says how it went.
#
#   tools/check_local.sh                       everything
#   tools/check_local.sh --only ci,arm64       some builds (the names of the table below)
#   tools/check_local.sh --list                the names
#   options: --jobs N (threads, default: all), --mem-gib N (memory for tests, default: what is available),
#            --no-timing (leave out the timing test)
#
# The exit code is 0 only if every build that ran passed.
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
OUT=build/check

# name | configure | test command (run in the root) | memory tokens | waits for the build of
# The test commands are those of TESTING.md section 1.
BUILDS=(
  "ci|cmake --preset ci|ctest --preset ci -j 4 && cmake --build --preset ci --target sbom|1|"
  "clang|cmake --preset ci -B build/clang -DCMAKE_CXX_COMPILER=clang++|ctest --test-dir build/clang --output-on-failure -V -j 4|1|"
  "portable|cmake --preset ci -B build/portable -DGROOVYCHACHA_SIMD=OFF -DGROOVYCHACHA_SHA512=OFF|ctest --test-dir build/portable --output-on-failure -V -j 4|1|"
  "static|cmake --preset ci -B build/static -DGROOVYCHACHA_STATIC=ON|ctest --test-dir build/static --output-on-failure -V -j 4|1|"
  "static-g++-14|cmake --preset ci -B build/static-g++-14 -DCMAKE_CXX_COMPILER=g++-14 -DGROOVYCHACHA_STATIC=ON|ctest --test-dir build/static-g++-14 --output-on-failure -V -j 4|1|"
  "arm64|cmake --preset arm64|ctest --preset arm64 -j 4 && cmake --build --preset arm64 --target sbom|1|"
  "arm64-static|cmake --preset arm64 -B build/arm64-static -DGROOVYCHACHA_STATIC=ON|QEMU_LD_PREFIX=/usr/aarch64-linux-gnu ctest --test-dir build/arm64-static --output-on-failure -V -j 4|1|"
  "s390x|cmake --preset s390x|ctest --preset s390x -j 2|1|ci"
  "mingw-x86_64|cmake --preset mingw-x86_64|cmake -DBINARY=build/mingw-x86_64/groovychacha.exe -DCOMPILER_ID=GNU -P cmake/check_hardening.cmake|0|"
  "sanitize|cmake --preset ci -B build/sanitize -DGROOVYCHACHA_SANITIZE=ON|ctest --test-dir build/sanitize --output-on-failure -V -j 4|1|"
  "fuzz|cmake --preset ci -B build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DGROOVYCHACHA_FUZZ=ON -DGROOVYCHACHA_BUILD_TESTS=OFF|ctest --test-dir build/fuzz -R fuzz_parsers --output-on-failure -V -j 2|0|"
  "debug|cmake --preset debug|ctest --preset debug -j 4|1|"
  "ct-g++-O0|cmake --preset ci -B build/ct-g++-O0 -DCMAKE_CXX_COMPILER=g++ -DGROOVYCHACHA_OPT_LEVEL=0|ctest --test-dir build/ct-g++-O0 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-g++-O2|cmake --preset ci -B build/ct-g++-O2 -DCMAKE_CXX_COMPILER=g++ -DGROOVYCHACHA_OPT_LEVEL=2|ctest --test-dir build/ct-g++-O2 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-g++-O3|cmake --preset ci -B build/ct-g++-O3 -DCMAKE_CXX_COMPILER=g++ -DGROOVYCHACHA_OPT_LEVEL=3|ctest --test-dir build/ct-g++-O3 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-g++-14-O0|cmake --preset ci -B build/ct-g++-14-O0 -DCMAKE_CXX_COMPILER=g++-14 -DGROOVYCHACHA_OPT_LEVEL=0|ctest --test-dir build/ct-g++-14-O0 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-g++-14-O2|cmake --preset ci -B build/ct-g++-14-O2 -DCMAKE_CXX_COMPILER=g++-14 -DGROOVYCHACHA_OPT_LEVEL=2|ctest --test-dir build/ct-g++-14-O2 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-g++-14-O3|cmake --preset ci -B build/ct-g++-14-O3 -DCMAKE_CXX_COMPILER=g++-14 -DGROOVYCHACHA_OPT_LEVEL=3|ctest --test-dir build/ct-g++-14-O3 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-clang++-O0|cmake --preset ci -B build/ct-clang++-O0 -DCMAKE_CXX_COMPILER=clang++ -DGROOVYCHACHA_OPT_LEVEL=0|ctest --test-dir build/ct-clang++-O0 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-clang++-O2|cmake --preset ci -B build/ct-clang++-O2 -DCMAKE_CXX_COMPILER=clang++ -DGROOVYCHACHA_OPT_LEVEL=2|ctest --test-dir build/ct-clang++-O2 -L constant-time --output-on-failure -V -j 4|0|"
  "ct-clang++-O3|cmake --preset ci -B build/ct-clang++-O3 -DCMAKE_CXX_COMPILER=clang++ -DGROOVYCHACHA_OPT_LEVEL=3|ctest --test-dir build/ct-clang++-O3 -L constant-time --output-on-failure -V -j 4|0|"
  "unicode|tools/fetch_ucd.sh build/ucd && cmake --preset ci -B build/unicode -DGROOVYCHACHA_REGENERATE_UNICODE=\"\$ROOT/build/ucd\"|ctest --test-dir build/unicode -R unicode_check --output-on-failure|0|"
  "interop|true|interop|1|ci arm64"
  "old-cpu|true|old_cpu|1|ci arm64"
  "timing|cmake --preset ci -B build/timing -DGROOVYCHACHA_TIMING_TESTS=ON -DGROOVYCHACHA_TIMING_SCALE=10|ctest --test-dir build/timing -R ct_timing --output-on-failure -V|0|"
)

JOBS=$(nproc)
MEM_GIB=$(( $(sed -n 's/^MemAvailable: *\([0-9]*\) kB/\1/p' /proc/meminfo) / 1048576 ))
ONLY=""
TIMING=1
while [ $# -gt 0 ]; do
  case "$1" in
    --only) ONLY=",$2,"; shift ;;
    --jobs) JOBS=$2; shift ;;
    --mem-gib) MEM_GIB=$2; shift ;;
    --no-timing) TIMING=0 ;;
    --list) for b in "${BUILDS[@]}"; do echo "${b%%|*}"; done; exit 0 ;;
    *) echo "check_local: unknown argument $1 (see the head of $0)" >&2; exit 2 ;;
  esac
  shift
done

selected() { [ -z "$ONLY" ] || [[ "$ONLY" == *",$1,"* ]]; }
names=()
for b in "${BUILDS[@]}"; do
  n=${b%%|*}
  [ "$n" = timing ] && [ "$TIMING" = 0 ] && continue
  selected "$n" && names+=("$n")
done
[ ${#names[@]} -gt 0 ] || { echo "check_local: no build selected" >&2; exit 2; }

# A phrase run takes 2 GiB for Argon2 and a little more for the rest of the process: 2.5 GiB a token.
TOKENS=$(( MEM_GIB * 2 / 5 ))
[ "$TOKENS" -ge 1 ] || { echo "check_local: ${MEM_GIB} GiB of free memory is less than one phrase run needs (2.5 GiB)" >&2; exit 2; }
pipelines=$(( ${#names[@]} ))
BUILD_JOBS=$(( (JOBS + pipelines - 1) / pipelines + 1 ))

mkdir -p "$OUT"
rm -f "$OUT"/*.status "$OUT"/*.built "$OUT"/*.log
SEM=$OUT/tokens
rm -f "$SEM"; mkfifo "$SEM"; exec 9<>"$SEM"; rm -f "$SEM"
for ((i = 0; i < TOKENS; i++)); do echo >&9; done

echo "check_local: ${#names[@]} builds, $JOBS threads ($BUILD_JOBS compile jobs a build), $MEM_GIB GiB for tests ($TOKENS phrase runs at once)"
START=$(date +%s)

# The local interop of TESTING.md section 6: the ci and arm64 builds make their files and each opens all.
interop() {
  local dir=$ROOT/build/interop
  rm -rf "$dir"
  build/ci/test_e2e build/ci/groovychacha . --interop-make "$dir" linux-x64 &&
    QEMU_LD_PREFIX=/usr/aarch64-linux-gnu build/arm64/test_e2e build/arm64/groovychacha . --interop-make "$dir" linux-arm64 &&
    build/ci/test_e2e build/ci/groovychacha . --interop-check "$dir" linux-x64,linux-arm64 &&
    QEMU_LD_PREFIX=/usr/aarch64-linux-gnu build/arm64/test_e2e build/arm64/groovychacha . --interop-check "$dir" linux-x64,linux-arm64
}

# The fallback to the portable code: the same binaries on CPUs that QEMU presents without the instructions that
# the code for them needs (Nehalem: no AVX2 and no SHA-512 instructions; Haswell: AVX2 only; Cortex-A72: no
# SHA-512 instructions). Each must say that it uses the portable SHA-512, pass the unit tests and open hello.gcha.
old_cpu() {
  local cpu dir=$ROOT/build/old-cpu run
  rm -rf "$dir" && mkdir -p "$dir" || return 1
  cp sample.key "$dir/sample.key" && chmod 600 "$dir/sample.key" || return 1
  for cpu in Nehalem Haswell cortex-a72; do
    echo "== $cpu"
    case $cpu in
      cortex-*) run="qemu-aarch64 -L /usr/aarch64-linux-gnu -cpu $cpu build/arm64" ;;
      *) run="qemu-x86_64 -cpu $cpu build/ci" ;;
    esac
    $run/test_primitives > "$dir/$cpu.txt" 2>&1 || { cat "$dir/$cpu.txt"; return 1; }
    cat "$dir/$cpu.txt"
    grep -q '^info: SHA-512 compression: portable code .* (what the program uses here' "$dir/$cpu.txt" || { echo "FAIL: not the portable SHA-512 on $cpu"; return 1; }
    $run/groovychacha act=dm in=hello.gcha out="$dir/$cpu.out" key="$dir/sample.key" || return 1
    cmp "$dir/$cpu.out" "$dir/Nehalem.out" && [ -s "$dir/$cpu.out" ] || return 1
  done
  cat "$dir/Nehalem.out"
}

pipeline() {
  local name=$1 configure=$2 tests=$3 tokens=$4 after=$5 log=$OUT/$1.log t0 dir rc=0 i
  t0=$(date +%s)
  {
    echo "== $name: $configure"
    if [ "$configure" != true ]; then
      eval "$configure" || rc=1
      dir=$(sed -n 's/.*-B \([^ ]*\).*/\1/p' <<<"$configure"); dir=${dir:-build/$(sed -n 's/.*--preset \([^ ]*\).*/\1/p' <<<"$configure")}
      [ $rc = 0 ] && { echo "== $name: build"; cmake --build "$dir" -j "$BUILD_JOBS" || rc=1; }
    fi
    [ $rc = 0 ] && touch "$OUT/$name.built"
    for dep in $after; do
      until [ -e "$OUT/$dep.built" ] || [ -e "$OUT/$dep.status" ]; do sleep 1; done
      [ -e "$OUT/$dep.built" ] || { echo "== $name: the build $dep failed"; rc=1; }
    done
    if [ $rc = 0 ]; then
      for ((i = 0; i < tokens; i++)); do read -r -u 9; done
      echo "== $name: tests"
      eval "$tests" || rc=1
      for ((i = 0; i < tokens; i++)); do echo >&9; done
    fi
  } > "$log" 2>&1
  local status=passed; [ $rc = 0 ] || status=FAILED
  printf '%-14s %-6s %4ds  %s\n' "$name" "$status" $(( $(date +%s) - t0 )) "$log" | tee "$OUT/$name.status"
}

declare -A spec
for b in "${BUILDS[@]}"; do spec[${b%%|*}]=$b; done
pids=()
timing_spec=""
for n in "${names[@]}"; do
  IFS='|' read -r name configure tests tokens after <<<"${spec[$n]}"
  if [ "$name" = timing ]; then timing_spec="$name|$configure|$tests"; continue; fi
  # A build that waits for one not selected waits for nothing: its directory must be built already.
  deps=""; for d in $after; do selected "$d" && deps+=" $d" || touch "$OUT/$d.built"; done
  pipeline "$name" "$configure" "$tests" "$tokens" "$deps" &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done

if [ -n "$timing_spec" ]; then
  IFS='|' read -r name configure tests <<<"$timing_spec"
  pipeline "$name" "$configure" "$tests" 0 ""
fi

failed=$(grep -l FAILED "$OUT"/*.status 2>/dev/null | wc -l)
echo "check_local: $(( $(date +%s) - START )) s, $(ls "$OUT"/*.status | wc -l) builds, $failed failed"
[ "$failed" = 0 ]
