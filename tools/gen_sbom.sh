#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Writes a CycloneDX 1.5 SBOM (JSON) for a built groovychacha binary to stdout: the binary with its
# SHA-256, the shared libraries it really loads, the Unicode data that is compiled in, and the compiler
# that built it. Runs in bash on Linux, on macOS (its bash 3.2 too) and on Windows (Git Bash).
#   Linux (ELF):   the libraries that the binary names (readelf), found where its compiler finds them,
#                  with their distribution package, version and SHA-256 where dpkg or rpm knows them,
#                  or the archives of the C and C++ runtime for a static binary. Both ask the binary and
#                  its compiler, not the machine that runs the script, so a cross build (arm64 on
#                  x86-64) is described as it is.
#   Windows (PE):  the C and C++ runtime of the compiler, which is linked in, as one component with the
#                  version of the compiler; the rest belongs to the system.
#   macOS (Mach-O): the libraries that the binary names (otool -L), with their version; they live in
#                  the shared cache of the system, so there is no file to hash. A universal file is
#                  macos-universal, a file of one architecture macos-arm64 or macos-x86_64.
#
#   tools/gen_sbom.sh ./groovychacha > groovychacha.cdx.json        (or: cmake --build <dir> --target sbom, Linux and macOS)
#
# SOURCE_DATE_EPOCH, if set, fixes the timestamp. SBOM_COMPILER_NAME and SBOM_COMPILER_VERSION name
# the compiler where it cannot be asked (MSVC); otherwise it is asked with --version. SBOM_PLATFORM
# names the platform (linux-arm64, windows-arm64, ...) where it should be written as the release names it.
set -eu
BIN=${1:-./groovychacha}
cd "$(dirname "$0")/.."
[ -x "$BIN" ] || { echo "gen_sbom: $BIN is not built; build it first" >&2; exit 1; }

esc() { local s=${1//\\/\\\\}; s=${s//\"/\\\"}; printf '%s' "$s"; }
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

VERSION=$(sed -n 's/^#define PACKAGE_VERSION "\(.*\)"/\1/p' src/version.h)
FORMAT=$(sed -n 's/^#define FORMAT_NAME_[0-9]* "GroovyChaCha \(.*\)"/\1/p' src/version.h | paste -sd, - | sed 's/,/, /g')
UNICODE=$(sed -n 's/^#define UNICODE_VERSION "\(.*\)"/\1/p' src/unicode_tables.h)
# A remote may carry a user name and a token before the host: they stay out of the SBOM.
REPO=$(git config --get remote.origin.url 2>/dev/null | sed 's#\.git$##; s#^git@github.com:#https://github.com/#; s#^\([a-z+]*://\)[^/@]*@#\1#' || true)
COMMIT=$(git rev-parse HEAD 2>/dev/null || true)
DIRTY=false
if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then DIRTY=true; fi
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
  STAMP=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
else
  STAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
fi
# A random (version 4) UUID.
HEX=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
VARIANT=$(printf '%s' "89ab" | cut -c$(( $(printf '%d' "0x${HEX:16:1}") % 4 + 1 )))
SERIAL="${HEX:0:8}-${HEX:8:4}-4${HEX:13:3}-${VARIANT}${HEX:17:3}-${HEX:20:12}"
DISTRO_ID=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"' || true)
DISTRO_ID=${DISTRO_ID:-linux}
DISTRO_VER=$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -d '"' || true)
# The bytes at offset $2, $3 of them, as one little-endian number.
le() { local v=0 i; local b=($(od -An -tu1 -j "$2" -N "$3" "$1")); for ((i = ${#b[@]} - 1; i >= 0; i--)); do v=$((v * 256 + b[i])); done; echo "$v"; }
MAGIC=$(od -An -tx1 -N4 "$BIN" | tr -d ' \n')
if [ "$MAGIC" = cffaedfe ] || [ "$MAGIC" = cafebabe ]; then
  KIND=macho
  case "$(lipo -archs "$BIN" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')" in
    "arm64 x86_64") PLATFORM=macos-universal ;;
    arm64) PLATFORM=macos-arm64 ;;
    x86_64) PLATFORM=macos-x86_64 ;;
    *) echo "gen_sbom: $BIN is neither x86-64 nor arm64" >&2; exit 1 ;;
  esac
elif [ "$(od -An -c -N2 "$BIN" | tr -d ' ')" = MZ ]; then
  KIND=pe
  case "$(le "$BIN" $(( $(le "$BIN" 60 4) + 4 )) 2)" in
    34404) PLATFORM=windows-x86_64 ;;  # 0x8664
    43620) PLATFORM=windows-arm64 ;;   # 0xAA64
    *) echo "gen_sbom: $BIN is neither x86-64 nor arm64" >&2; exit 1 ;;
  esac
else
  KIND=elf
  case "$(readelf -h "$BIN" | sed -n 's/^ *Machine: *//p')" in
    *X86-64*) PLATFORM=linux-x86_64 ;;
    *AArch64*) PLATFORM=linux-aarch64 ;;
    *) echo "gen_sbom: $BIN is neither x86-64 nor arm64" >&2; exit 1 ;;
  esac
fi
PLATFORM=${SBOM_PLATFORM:-$PLATFORM}

CXX_BIN=${CXX:-g++}
if [ -n "${SBOM_COMPILER_NAME:-}" ]; then
  CXX_NAME=$SBOM_COMPILER_NAME
  CXX_VER=${SBOM_COMPILER_VERSION:-}
  CXX_FULL="$CXX_NAME ${CXX_VER}"
else
  CXX_FULL=$("$CXX_BIN" --version 2>/dev/null | head -n 1 || true)
  CXX_VER=$("$CXX_BIN" -dumpfullversion 2>/dev/null || true)
  CXX_NAME=$(basename "$CXX_BIN")
fi

# Packages (name, version, arch) that own a file, empty if the file belongs to none we can query.
owner() {
  local f=$1 pkg=""
  if command -v dpkg >/dev/null 2>&1; then
    pkg=$(dpkg -S "$f" 2>/dev/null | head -n 1 | cut -d: -f1 || true)
    if [ -n "$pkg" ]; then
      dpkg-query -W -f='deb\t${Package}\t${Version}\t${Architecture}\n' "$pkg" 2>/dev/null | head -n 1 || true
      return
    fi
  fi
  if command -v rpm >/dev/null 2>&1; then
    rpm -qf --qf 'rpm\t%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n' "$f" 2>/dev/null | head -n 1 || true
  fi
}

order=()
LIBDESC="Loaded dynamically at run time"
PROPS=""
# One line per distinct file the binary loads: the libraries it needs and its dynamic loader. A static
# binary (no loader) loads nothing: what was linked into it is the archives of the C and C++ runtime.
# Windows: the binary loads libraries of the system only; the runtime of the compiler is inside it
# (MSVC: /MT, with the Universal C Runtime of the Windows SDK; MinGW: -static).
LIBS=""
if [ "$KIND" = pe ] || [ "$KIND" = macho ]; then
  [ "$KIND" = pe ] && PROPS+='{ "name": "linking", "value": "static runtime" },'
elif ! readelf -lW "$BIN" | grep -q "INTERP"; then
  LIBDESC="Linked statically into the binary"
  LIBS=""
  for a in libstdc++.a libgcc.a libgcc_eh.a libc.a; do
    path=$("$CXX_BIN" -print-file-name="$a" 2>/dev/null || true)
    if [ -f "$path" ]; then LIBS+="$(readlink -f "$path")"$'\n'; fi
  done
  LIBS=$(printf '%s' "$LIBS" | sort -u)
  PROPS+='{ "name": "linking", "value": "static" },'
else
  LIBDESC="Loaded dynamically at run time"
  NAMES=$(readelf -dW "$BIN" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'; readelf -lW "$BIN" | sed -n 's/.*interpreter: \(.*\)\]/\1/p' | xargs -n1 basename)
  LIBS=$(for n in $NAMES; do p=$("$CXX_BIN" -print-file-name="$n"); [ -e "$p" ] && readlink -f "$p"; done | sort -u)
fi

# One component per package (a package may own several loaded files); a file no package manager
# knows becomes a component of its own.
[ "$KIND" = elf ] && declare -A pkgmeta pkgfiles  # not in the bash 3.2 of macOS, which has no LIBS
order=()
for f in $LIBS; do
  name=$(basename "$f")
  info=$(owner "$f")
  kind=""; pname=""; pver=""; parch=""
  if [ -n "$info" ]; then IFS=$'\t' read -r kind pname pver parch <<<"$info"; fi
  key="${kind:-file}|${pname:-$name}|$pver|$parch"
  if [ -z "${pkgmeta[$key]+x}" ]; then pkgmeta[$key]=$key; pkgfiles[$key]=""; order+=("$key"); fi
  pkgfiles[$key]+="${pkgfiles[$key]:+,
}        { \"name\": \"file\", \"value\": \"$(esc "$f")\" },
      { \"name\": \"file-sha256\", \"value\": \"$(sha "$f")\" }"
done

# The third-party material in the binary: tables generated from the Unicode Character Database.
comp="    {
      \"bom-ref\": \"data:unicode-character-database\",
      \"type\": \"data\",
      \"name\": \"Unicode Character Database\",
      \"version\": \"$(esc "$UNICODE")\",
      \"description\": \"Normalisation data, compiled in as src/unicode_tables.h (generated by tools/gen_unicode.cpp); used for the canonical form of a phrase\",
      \"licenses\": [ { \"license\": { \"name\": \"Unicode License v3\", \"url\": \"https://www.unicode.org/license.txt\" } } ],
      \"externalReferences\": [ { \"type\": \"distribution\", \"url\": \"https://www.unicode.org/Public/$(esc "$UNICODE")/ucd/\" } ]
    }"
deps="\"data:unicode-character-database\""
if [ "$KIND" = pe ]; then
  entry="    {
      \"bom-ref\": \"lib:compiler-runtime\",
      \"type\": \"library\",
      \"name\": \"$(esc "$CXX_NAME") C and C++ runtime\","
  [ -n "$CXX_VER" ] && entry+="
      \"version\": \"$(esc "$CXX_VER")\","
  entry+="
      \"description\": \"Linked statically into the binary: the C and C++ runtime libraries that come with the compiler and, for MSVC, the Universal C Runtime of the Windows SDK. The version is that of the compiler\"
    }"
  comp+=",
$entry"
  deps+=", \"lib:compiler-runtime\""
fi
if [ "$KIND" = macho ]; then
  # One component per library, from "<path> (compatibility version X, current version Y)". Library
  # lines start with a tab; a universal file lists them once per architecture.
  while IFS= read -r line; do
    case "$line" in $'\t'*) ;; *) continue ;; esac
    path=${line%% (*}
    path=${path#"${path%%[![:space:]]*}"}
    ver=${line##*current version }
    ver=${ver%)}
    [ -n "$path" ] || continue
    ref="lib:$path"
    case "$deps" in *"\"$(esc "$ref")\""*) continue ;; esac
    entry="    {
      \"bom-ref\": \"$(esc "$ref")\",
      \"type\": \"library\",
      \"name\": \"$(esc "$(basename "$path")")\",
      \"version\": \"$(esc "$ver")\",
      \"description\": \"Loaded dynamically at run time; part of macOS\",
      \"properties\": [ { \"name\": \"path\", \"value\": \"$(esc "$path")\" } ]
    }"
    comp+=",
$entry"
    deps+=", \"$(esc "$ref")\""
  done < <(otool -L "$BIN")
fi
for key in ${order[@]+"${order[@]}"}; do
  IFS='|' read -r kind pname pver parch <<<"$key"
  ref="pkg:$pname"
  entry="    {
      \"bom-ref\": \"$(esc "$ref")\",
      \"type\": \"library\",
      \"name\": \"$(esc "$pname")\","
  [ -n "$pver" ] && entry+="
      \"version\": \"$(esc "$pver")\","
  entry+="
      \"description\": \"$LIBDESC\","
  if [ "$kind" != file ]; then
    qual="arch=$parch"
    [ -n "$DISTRO_VER" ] && qual="$qual&distro=$DISTRO_ID-$DISTRO_VER"
    entry+="
      \"purl\": \"pkg:$kind/$DISTRO_ID/$(esc "$pname")@$(esc "$pver")?$qual\","
  fi
  entry+="
      \"properties\": [
${pkgfiles[$key]}
      ]
    }"
  comp+="${comp:+,
}$entry"
  deps+="${deps:+, }\"$(esc "$ref")\""
done

cat <<EOF
{
  "\$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:$SERIAL",
  "version": 1,
  "metadata": {
    "timestamp": "$STAMP",
    "tools": {
      "components": [
        { "type": "application", "name": "$(esc "$CXX_NAME")"$([ -n "$CXX_VER" ] && printf ', "version": "%s"' "$(esc "$CXX_VER")"), "description": "$(esc "$CXX_FULL")" },
        { "type": "application", "name": "tools/gen_sbom.sh", "description": "Generated this document from the binary and the libraries it loads" }
      ]
    },
    "component": {
      "bom-ref": "groovychacha",
      "type": "application",
      "name": "GroovyChaCha",
      "version": "$VERSION",
      "description": "Command line file encryption for Linux, macOS and Windows on x86-64 and arm64: three ChaCha20 streams on 512-bit blocks under a 512-bit key, with three 256-bit keys of their own for every segment of 2^n blocks, HMAC-SHA-512 authentication, Argon2i or Argon2id phrase derivation. ChaCha20, SHA-512, HMAC, BLAKE2b, Argon2 and CRC-32 are implemented in this repository from their standards; no cryptographic library is linked.",
      "author": "Andy van Wezel",
      "licenses": [ { "license": { "id": "MIT" } } ],
      "purl": "pkg:github/avw1ein/groovychacha@$VERSION",
      "hashes": [ { "alg": "SHA-256", "content": "$(sha "$BIN")" } ],
      "externalReferences": [ { "type": "vcs", "url": "$(esc "$REPO")" } ],
      "properties": [
        $PROPS
        { "name": "platform", "value": "$PLATFORM" },
        { "name": "file-format", "value": "$(esc "$FORMAT")" },
        { "name": "source-commit", "value": "$COMMIT" },
        { "name": "source-tree-modified", "value": "$DIRTY" },
        { "name": "bundled-implementations", "value": "ChaCha20 (RFC 8439), SHA-512 (FIPS 180-4), HMAC (RFC 2104), BLAKE2b (RFC 7693), Argon2i and Argon2id (RFC 9106), CRC-32 (IEEE 802.3), Unicode normalisation (UAX #15)" }
      ]
    }
  },
  "components": [
$comp
  ],
  "dependencies": [
    { "ref": "groovychacha", "dependsOn": [ $deps ] }
  ]
}
EOF
