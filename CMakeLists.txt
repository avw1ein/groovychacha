# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Build:  cmake --preset default && cmake --build --preset default && ctest --preset default

cmake_minimum_required(VERSION 3.16)
project(GroovyChaCha LANGUAGES CXX)

option(GROOVYCHACHA_BIG_ENDIAN_TEST "Test build for Linux on s390x, a big-endian CPU, under QEMU user mode (the preset s390x): the program, the unit tests and the interop test against a little-endian build only. Not a target of a release" OFF)
set(GROOVYCHACHA_INTEROP_PEER "" CACHE PATH "With GROOVYCHACHA_BIG_ENDIAN_TEST: the build directory of a little-endian build (build/ci) whose program the interop test exchanges files with")

# Linux, macOS or Windows, on x86-64 or arm64. The architecture is asked of the compiler, not of
# CMAKE_SYSTEM_PROCESSOR, which names the machine of the build; an arm64 build on x86-64 is a cross
# build (the preset arm64). A universal macOS build (the preset universal) compiles every file for
# both architectures, so it targets both.
include(CheckCXXSourceCompiles)
list(LENGTH CMAKE_OSX_ARCHITECTURES groovychacha_osx_archs)
if(APPLE AND groovychacha_osx_archs GREATER 1)
  set(GROOVYCHACHA_TARGET_X86_64 ON)
  set(GROOVYCHACHA_TARGET_ARM64 ON)
else()
  check_cxx_source_compiles("#if !defined(__x86_64__) && !defined(_M_X64)\n#error not x86-64\n#endif\nint main() { return 0; }" GROOVYCHACHA_TARGET_X86_64)
  check_cxx_source_compiles("#if !defined(__aarch64__) && !defined(_M_ARM64)\n#error not arm64\n#endif\nint main() { return 0; }" GROOVYCHACHA_TARGET_ARM64)
endif()
if(GROOVYCHACHA_BIG_ENDIAN_TEST)
  check_cxx_source_compiles("#ifndef __s390x__\n#error not s390x\n#endif\nint main() { return 0; }" GROOVYCHACHA_TARGET_S390X)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT GROOVYCHACHA_TARGET_S390X)
    message(FATAL_ERROR "GROOVYCHACHA_BIG_ENDIAN_TEST is for Linux on s390x (the preset s390x)")
  endif()
  if(NOT GROOVYCHACHA_INTEROP_PEER)
    message(FATAL_ERROR "GROOVYCHACHA_BIG_ENDIAN_TEST needs GROOVYCHACHA_INTEROP_PEER, the build directory of a little-endian build")
  endif()
elseif(NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE OR WIN32) OR NOT (GROOVYCHACHA_TARGET_X86_64 OR GROOVYCHACHA_TARGET_ARM64))
  message(FATAL_ERROR "GroovyChaCha builds for Linux, macOS and Windows on x86-64 and arm64 only")
endif()

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(GROOVYCHACHA_WERROR "Treat compiler warnings as errors" OFF)
option(GROOVYCHACHA_BUILD_TESTS "Build the tests" ON)
option(GROOVYCHACHA_HARDEN "Compile and link with the hardening flags of STRUCTURE.md section 12" ON)
set(GROOVYCHACHA_OPT_LEVEL "2" CACHE STRING "Optimisation level (-O<level>) of the Release build; the constant-time checks run it at 0, 2 and 3")
option(GROOVYCHACHA_TIMING_TESTS "Add the statistical timing test ct_timing (takes seconds and is sensitive to a busy machine)" OFF)
set(GROOVYCHACHA_TIMING_SCALE "1" CACHE STRING "Sample multiplier of ct_timing; 10 for a long run")
option(GROOVYCHACHA_STATIC "Linux: link the program statically (a static PIE: no library of the system is needed at run time). The tests that need the dynamic loader (the preloaded residue scan) are left out" OFF)
option(GROOVYCHACHA_CODESIGN "macOS: sign the program with the hardened runtime and without entitlements (STRUCTURE.md section 12)" ON)
set(GROOVYCHACHA_CODESIGN_IDENTITY "-" CACHE STRING "macOS: the codesign identity; - is an ad hoc signature, a Developer ID name signs for distribution")
option(GROOVYCHACHA_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC and Clang)" OFF)
option(GROOVYCHACHA_FUZZ "Clang on Linux: add fuzz_parsers, which feeds random bytes to the code that reads the e-mail text, the container and the phrase for a minute (libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer)" OFF)
option(GROOVYCHACHA_SIMD "Build the vector code of ChaCha20 (AVX2 on x86-64, NEON on arm64), which the program uses where the CPU can run it; OFF builds the portable ChaCha20 only" ON)
option(GROOVYCHACHA_SHA512 "Build the SHA-512 code with the SHA-512 instructions of x86-64 and arm64, which the program uses where the CPU can run it; OFF builds the portable SHA-512 only" ON)
option(GROOVYCHACHA_SHA512_REQUIRED "Stop when the compiler cannot build the code with the SHA-512 instructions (the workflows); OFF builds the portable SHA-512 only then" OFF)
option(GROOVYCHACHA_BOOK "Add the targets book, which builds the book GroovyChaCha.pdf from the manuscript in doc/book into book/ of the build directory (needs pandoc and LuaLaTeX), and book_check, which lists the sections of the documents that changed since the book was written (doc/README.md)" OFF)
set(GROOVYCHACHA_REGENERATE_UNICODE "" CACHE PATH
    "Directory with the Unicode data files of the pinned version (tools/fetch_ucd.sh fills it); adds the targets regenerate_unicode and check_unicode and the test unicode_check")

# GCC or Clang on Linux, Apple clang on macOS; MSVC on Windows (the release), and MinGW-w64 GCC for the compile check of the
# Windows code on Linux (the preset mingw-x86_64). -O2 (not -O3), and no -DNDEBUG.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang" AND NOT CMAKE_CXX_SIMULATE_ID STREQUAL "MSVC")
  set(CMAKE_CXX_FLAGS_RELEASE "-O${GROOVYCHACHA_OPT_LEVEL}")
  add_compile_options(-Wall -Wextra)
  if(GROOVYCHACHA_WERROR)
    add_compile_options(-Werror)
  endif()
  # No DLLs to ship next to the program: the C and C++ runtimes are linked in.
  if(MINGW)
    add_link_options(-static)
  endif()
elseif(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  set(CMAKE_CXX_FLAGS_RELEASE "/O2 /Ob2")  # no /DNDEBUG, as on Linux
  add_compile_options(/W4 /utf-8)
  if(GROOVYCHACHA_WERROR)
    add_compile_options(/WX)
  endif()
else()
  message(FATAL_ERROR "GroovyChaCha builds with GCC or Clang, or with MSVC on Windows")
endif()
if(GROOVYCHACHA_STATIC AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "GROOVYCHACHA_STATIC is for Linux (Windows builds link their runtime statically already; macOS has no static executables)")
endif()
if(GROOVYCHACHA_BIG_ENDIAN_TEST)
  set(GROOVYCHACHA_SIMD OFF CACHE BOOL "" FORCE)
  set(GROOVYCHACHA_SHA512 OFF CACHE BOOL "" FORCE)
  add_compile_definitions(GROOVYCHACHA_BIG_ENDIAN_TEST)
endif()

# One platform file per OS (src/platform.h): the only code that includes OS headers.
if(WIN32)
  set(GROOVYCHACHA_PLATFORM_SOURCE src/platform_win32.cpp)
  set(GROOVYCHACHA_TEST_OS_SOURCE test/test_os_win32.cpp)
else()
  set(GROOVYCHACHA_PLATFORM_SOURCE src/platform_posix.cpp)
  set(GROOVYCHACHA_TEST_OS_SOURCE test/test_os_posix.cpp)
endif()

include(cmake/harden.cmake)

set(GROOVYCHACHA_CORE_SOURCES
  src/armor.cpp
  src/blake2b.cpp
  src/chacha20.cpp
  src/common.cpp
  src/container.cpp
  src/crc32.cpp
  src/groovychacha_cipher.cpp
  src/kdf.cpp
  src/keys.cpp
  ${GROOVYCHACHA_PLATFORM_SOURCE}
  src/sha512.cpp
  src/text.cpp)

# The vector code of ChaCha20: one file per architecture. AVX2 is not in the x86-64 baseline, so its
# compiler flag goes on that file only, so that no other code can come to hold an AVX2 instruction;
# whether it is used is decided when the program runs (cpu_has_avx2 in the platform layer). NEON is in
# the arm64 baseline. Microsoft's compiler takes the AVX2 intrinsics without a flag. A universal macOS
# build gets both files (each is empty for the architecture that is not its own) and the AVX2 flag for
# the x86-64 half only.
if(GROOVYCHACHA_SIMD)
  if(GROOVYCHACHA_TARGET_X86_64)
    list(APPEND GROOVYCHACHA_CORE_SOURCES src/chacha20_x86.cpp)
    if(APPLE)
      set_source_files_properties(src/chacha20_x86.cpp PROPERTIES COMPILE_OPTIONS "-Xarch_x86_64;-mavx2")
    elseif(NOT MSVC)
      set_source_files_properties(src/chacha20_x86.cpp PROPERTIES COMPILE_OPTIONS "-mavx2")
    endif()
  endif()
  if(GROOVYCHACHA_TARGET_ARM64)
    list(APPEND GROOVYCHACHA_CORE_SOURCES src/chacha20_arm.cpp)
  endif()
  set_source_files_properties(src/chacha20.cpp PROPERTIES COMPILE_DEFINITIONS GROOVYCHACHA_SIMD)
endif()

# The SHA-512 instructions of x86-64 and arm64, by the same rules: one file per architecture, its flag on that
# file only, and the choice made when the program runs (cpu_has_sha512 in the platform layer). GCC has the
# intrinsics of x86-64 from version 14 and Clang from 17. A compiler without them builds the portable code
# only, or nothing with GROOVYCHACHA_SHA512_REQUIRED, which the workflows set, so that a release cannot come to
# lack them unseen. No Mac with an Intel CPU has the instructions, so a macOS build has the arm64 file only. A
# MinGW build has the portable code only: GCC for Windows does not align the stack for 256-bit registers (GCC
# bug 54412), and no CPU of the checks would show a crash in this code.
set(GROOVYCHACHA_HAVE_SHA512 OFF)
if(GROOVYCHACHA_SHA512)
  function(groovychacha_sha512_file file code)  # the flags follow
    set(flags ${ARGN})
    string(REPLACE ";" " " CMAKE_REQUIRED_FLAGS "${flags}")
    set(var GROOVYCHACHA_HAVE_${file})
    check_cxx_source_compiles("${code}" ${var})
    if(${var})
      set(GROOVYCHACHA_CORE_SOURCES ${GROOVYCHACHA_CORE_SOURCES} src/${file}.cpp PARENT_SCOPE)
      set_source_files_properties(src/${file}.cpp PROPERTIES COMPILE_OPTIONS "${flags}")
      string(TOUPPER "GROOVYCHACHA_${file}" definition)  # GROOVYCHACHA_SHA512_X86 or GROOVYCHACHA_SHA512_ARM
      set_source_files_properties(src/sha512.cpp PROPERTIES COMPILE_DEFINITIONS ${definition})
      set(GROOVYCHACHA_HAVE_SHA512 ON PARENT_SCOPE)
    elseif(GROOVYCHACHA_SHA512_REQUIRED)
      message(FATAL_ERROR "GROOVYCHACHA_SHA512_REQUIRED: this compiler cannot build src/${file}.cpp")
    else()
      message(STATUS "This compiler has no SHA-512 instructions: portable SHA-512 only")
    endif()
  endfunction()
  if(GROOVYCHACHA_TARGET_X86_64 AND NOT APPLE AND NOT MINGW)
    set(flags -mavx2 -msha512)
    if(MSVC)
      set(flags "")
    endif()
    groovychacha_sha512_file(sha512_x86 "#include <immintrin.h>
      int main() {
        __m256i x = _mm256_setzero_si256();
        x = _mm256_sha512rnds2_epi64(x, x, _mm_setzero_si128());
        x = _mm256_sha512msg2_epi64(_mm256_sha512msg1_epi64(x, _mm_setzero_si128()), x);
        return _mm_cvtsi128_si32(_mm256_castsi256_si128(x));
      }" ${flags})
  endif()
  if(GROOVYCHACHA_TARGET_ARM64)
    set(flags -march=armv8.2-a+sha3)  # the compilers have the SHA-512 instructions in the group sha3
    if(MSVC)
      set(flags "")
    elseif(APPLE)
      set(flags -Xarch_arm64 -march=armv8.2-a+sha3)
    endif()
    groovychacha_sha512_file(sha512_arm "#if defined(__aarch64__) || defined(_M_ARM64)
      #include <arm_neon.h>
      int main() {
        uint64x2_t x = vdupq_n_u64(0);
        x = vsha512h2q_u64(vsha512hq_u64(x, x, x), x, x);
        x = vsha512su1q_u64(vsha512su0q_u64(x, x), x, x);
        return (int)vgetq_lane_u64(x, 0);
      }
      #else
      int main() { return 0; }
      #endif" ${flags})
  endif()
endif()

add_library(groovychacha_core STATIC ${GROOVYCHACHA_CORE_SOURCES})
target_include_directories(groovychacha_core PUBLIC src)

add_executable(groovychacha src/main.cpp)
target_link_libraries(groovychacha PRIVATE groovychacha_core)
if(WIN32)
  target_link_libraries(groovychacha_core PUBLIC bcrypt advapi32)  # advapi32: the access control list of the process
  if(MINGW)
    target_link_options(groovychacha PRIVATE -municode)  # wmain, the wide arguments
  endif()
endif()
if(GROOVYCHACHA_STATIC)
  # Only the programs that are shipped or scanned; the test programs stay dynamic (Valgrind and the
  # preloaded scanner need the dynamic loader). CMake puts -pie after the link options, and -pie after
  # -static-pie makes a dynamic executable, so the flag goes in with the libraries, at the end.
  function(groovychacha_make_static target)
    target_link_libraries(${target} PRIVATE -static-pie)
  endfunction()
  groovychacha_make_static(groovychacha)
endif()
if(APPLE AND GROOVYCHACHA_CODESIGN)
  find_program(GROOVYCHACHA_CODESIGN_TOOL codesign)
  if(NOT GROOVYCHACHA_CODESIGN_TOOL)
    message(FATAL_ERROR "codesign not found (GROOVYCHACHA_CODESIGN=OFF builds without signing)")
  endif()
  # The hardened runtime is what refuses a debugger and injected code to a process that is not
  # signed to allow it; no --entitlements, so no get-task-allow either. An ad hoc signature carries
  # the flag as well; a real identity adds the secure timestamp that notarization asks for.
  set(groovychacha_sign_args --force --options runtime --sign "${GROOVYCHACHA_CODESIGN_IDENTITY}")
  if(NOT GROOVYCHACHA_CODESIGN_IDENTITY STREQUAL "-")
    list(APPEND groovychacha_sign_args --timestamp)
  endif()
  add_custom_command(TARGET groovychacha POST_BUILD
    COMMAND ${GROOVYCHACHA_CODESIGN_TOOL} ${groovychacha_sign_args} $<TARGET_FILE:groovychacha>
    COMMENT "Signing groovychacha (hardened runtime)"
    VERBATIM)
endif()
install(TARGETS groovychacha RUNTIME DESTINATION bin)
install(FILES README.md LICENSE LICENSE.Unicode DESTINATION share/doc/groovychacha)

# Runs TOOL with ARGS and writes what it prints to a file (no shell redirection needed).
set(GROOVYCHACHA_GENERATE ${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate.cmake)

if(GROOVYCHACHA_REGENERATE_UNICODE)
  set(UCD "${GROOVYCHACHA_REGENERATE_UNICODE}")
  add_executable(gen_unicode EXCLUDE_FROM_ALL tools/gen_unicode.cpp)
  add_executable(unicode_conformance EXCLUDE_FROM_ALL test/unicode_conformance.cpp test/text_reference.cpp)
  target_include_directories(unicode_conformance PRIVATE test)
  target_link_libraries(unicode_conformance PRIVATE groovychacha_core)
  set(GENERATED_TABLES ${CMAKE_BINARY_DIR}/unicode_tables.h)
  # The tables are part of the file format: regenerating them is for a new format only.
  add_custom_target(regenerate_unicode
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_unicode> "-DARGS=${UCD}$<SEMICOLON>${CMAKE_CURRENT_SOURCE_DIR}/LICENSE.Unicode"
            -DOUT=${GENERATED_TABLES} -P ${GROOVYCHACHA_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${GENERATED_TABLES} ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_tables.h
    COMMAND unicode_conformance ${UCD}/NormalizationTest.txt
    DEPENDS gen_unicode unicode_conformance
    COMMENT "Regenerating src/unicode_tables.h"
    VERBATIM)
  # The committed tables must be what the generator makes of the data, and must pass the conformance file.
  add_custom_target(check_unicode
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_unicode> "-DARGS=${UCD}$<SEMICOLON>${CMAKE_CURRENT_SOURCE_DIR}/LICENSE.Unicode"
            -DOUT=${GENERATED_TABLES} -P ${GROOVYCHACHA_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E compare_files ${GENERATED_TABLES} ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_tables.h
    COMMAND unicode_conformance ${UCD}/NormalizationTest.txt
    DEPENDS gen_unicode unicode_conformance
    COMMENT "Checking src/unicode_tables.h against the Unicode data"
    VERBATIM)
endif()

# The book: GroovyChaCha.pdf, set from the manuscript in doc/book (doc/README.md). The release workflow
# builds it for a release, so this is never part of a normal build.
if(GROOVYCHACHA_BOOK)
  find_program(GROOVYCHACHA_BOOK_BASH bash REQUIRED)
  set(GROOVYCHACHA_BOOK_BUILD ${CMAKE_COMMAND} -E env BOOK_BUILD=${CMAKE_BINARY_DIR}/book
      ${GROOVYCHACHA_BOOK_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/doc/book/build.sh)
  add_custom_target(book
    COMMAND ${GROOVYCHACHA_BOOK_BUILD} pdf
    COMMENT "Building the book"
    USES_TERMINAL
    VERBATIM)
  add_custom_target(book_check
    COMMAND ${GROOVYCHACHA_BOOK_BUILD} check
    COMMENT "Checking the book against the documents"
    USES_TERMINAL
    VERBATIM)
endif()

# CycloneDX SBOM of the binary just built; it holds the binary's hash, so it is generated, not committed.
# Linux and macOS; on Windows the release workflow calls tools/gen_sbom.sh itself.
find_program(GROOVYCHACHA_BASH bash)
if(GROOVYCHACHA_BASH AND (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE) AND NOT GROOVYCHACHA_BIG_ENDIAN_TEST)
  add_custom_target(sbom
    COMMAND ${CMAKE_COMMAND} -DTOOL=${GROOVYCHACHA_BASH} -DCXX=${CMAKE_CXX_COMPILER}
            "-DARGS=${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_sbom.sh$<SEMICOLON>$<TARGET_FILE:groovychacha>"
            -DOUT=${CMAKE_BINARY_DIR}/groovychacha.cdx.json -P ${GROOVYCHACHA_GENERATE}
    DEPENDS groovychacha
    COMMENT "Writing groovychacha.cdx.json"
    VERBATIM)
endif()

# The fuzzer (TESTING.md section 1), independent of the other tests. It compiles the sources of the
# library itself: libFuzzer and the sanitizers need their instrumentation in every one of them.
if(GROOVYCHACHA_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "GROOVYCHACHA_FUZZ is for Clang on Linux (libFuzzer), not for a cross build")
  endif()
  enable_testing()
  set(FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
  add_executable(fuzz_parsers test/fuzz_parsers.cpp ${GROOVYCHACHA_CORE_SOURCES})
  # The control: the same with a fault in it that the fuzzer must find.
  add_executable(fuzz_control test/fuzz_parsers.cpp ${GROOVYCHACHA_CORE_SOURCES})
  target_compile_definitions(fuzz_control PRIVATE GROOVYCHACHA_FUZZ_CONTROL)
  foreach(target fuzz_parsers fuzz_control)
    target_include_directories(${target} PRIVATE src)
    target_compile_options(${target} PRIVATE ${FUZZ_FLAGS} -fno-omit-frame-pointer -U_FORTIFY_SOURCE)
    target_link_options(${target} PRIVATE ${FUZZ_FLAGS})
  endforeach()

  # The seeds: the fixtures behind the byte that chooses the case (b % 5: the letter A is 65, case 0, B case 1),
  # and a short text for each of the other cases (D is 68, case 3; the bytes 4, 29 and 44 are case 4 at n = 0,
  # 5 and 8, b / 5 % 17). What the fuzzer finds goes to corpus/, for the next run.
  set(FUZZ_DIR ${CMAKE_BINARY_DIR}/fuzz)
  file(REMOVE_RECURSE ${FUZZ_DIR}/seeds)  # the seeds are those of this configure, and nothing of an earlier one
  file(MAKE_DIRECTORY ${FUZZ_DIR}/seeds ${FUZZ_DIR}/corpus ${FUZZ_DIR}/control)
  file(GLOB FUZZ_FIXTURES RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/hello.gcha
    ${CMAKE_CURRENT_SOURCE_DIR}/test/format-1.4.0/*)
  foreach(case A B)
    file(WRITE ${FUZZ_DIR}/case-${case} ${case})
    foreach(fixture ${FUZZ_FIXTURES})
      string(REPLACE "/" "-" name ${fixture})
      execute_process(COMMAND cat ${FUZZ_DIR}/case-${case} ${CMAKE_CURRENT_SOURCE_DIR}/${fixture}
        OUTPUT_FILE ${FUZZ_DIR}/seeds/${case}-${name} RESULT_VARIABLE failed)
      if(failed)
        message(FATAL_ERROR "cannot write the seeds of the fuzzer")
      endif()
    endforeach()
  endforeach()
  file(WRITE ${FUZZ_DIR}/seeds/4-phrase "4a phrase of more than twenty characters")
  file(WRITE ${FUZZ_DIR}/seeds/D-text "Dsome data for the e-mail text")
  foreach(level max:4 high:29 medium:44)
    string(REPLACE ":" ";" level ${level})
    list(GET level 0 name)
    list(GET level 1 byte)
    string(ASCII ${byte} first)
    file(WRITE ${FUZZ_DIR}/seeds/data-${name} "${first}some data for the container, in segments")
  endforeach()

  # -close_fd_mask=2 silences the error messages of the program, not those of the fuzzer. The control ends
  # at its first find, which takes a few thousand runs as a rule and some tens of thousands at most: a second
  # or two on an idle machine. Its ten minutes are for a busy one, where the runs are slower and one of them
  # can stall for more than a minute.
  add_test(NAME fuzz_parsers COMMAND fuzz_parsers -max_len=4096 -close_fd_mask=2 -max_total_time=60
    -artifact_prefix=${FUZZ_DIR}/ ${FUZZ_DIR}/corpus ${FUZZ_DIR}/seeds)
  add_test(NAME fuzz_parsers_detects_a_fault COMMAND fuzz_control -max_len=64 -close_fd_mask=2 -max_total_time=600
    -artifact_prefix=${FUZZ_DIR}/control/)
  set_tests_properties(fuzz_parsers_detects_a_fault PROPERTIES PASS_REGULAR_EXPRESSION "heap-buffer-overflow")
endif()

if(GROOVYCHACHA_BUILD_TESTS AND GROOVYCHACHA_BIG_ENDIAN_TEST)
  # s390x (TESTING.md section 1): the unit tests, and files exchanged with a little-endian build. The
  # end-to-end test is not run: QEMU does not hold a child to an address-space limit, and the residue
  # scan reads little-endian marks.
  enable_testing()
  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp ${GROOVYCHACHA_TEST_OS_SOURCE})
  target_link_libraries(test_primitives PRIVATE groovychacha_core)
  add_test(NAME primitives COMMAND test_primitives)
  add_executable(test_e2e test/test_e2e.cpp ${GROOVYCHACHA_TEST_OS_SOURCE})
  target_link_libraries(test_e2e PRIVATE groovychacha_core)
  add_test(NAME interop
    COMMAND ${CMAKE_COMMAND} -DSOURCE=${CMAKE_CURRENT_SOURCE_DIR} -DDIR=${CMAKE_BINARY_DIR}/interop
            -DSELF_E2E=$<TARGET_FILE:test_e2e> -DSELF_EXE=$<TARGET_FILE:groovychacha> -DSELF_LABEL=s390x
            -DPEER_E2E=${GROOVYCHACHA_INTEROP_PEER}/test_e2e -DPEER_EXE=${GROOVYCHACHA_INTEROP_PEER}/groovychacha -DPEER_LABEL=linux-x64
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/interop_test.cmake)
elseif(GROOVYCHACHA_BUILD_TESTS)
  enable_testing()

  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp ${GROOVYCHACHA_TEST_OS_SOURCE})
  target_link_libraries(test_primitives PRIVATE groovychacha_core)
  if(WIN32)
    target_link_libraries(test_primitives PRIVATE psapi advapi32)  # QueryWorkingSetEx: which pages are locked; advapi32: the access control list
  endif()
  if(MSVC)
    # The test blocks reuse the names msg, a, b on purpose; each block stands alone.
    target_compile_options(test_primitives PRIVATE /wd4456)
  endif()
  add_test(NAME primitives COMMAND test_primitives)
  if(GROOVYCHACHA_HARDEN)
    add_test(NAME hardening
      COMMAND ${CMAKE_COMMAND} -DBINARY=$<TARGET_FILE:groovychacha> -DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID} -DSTATIC=${GROOVYCHACHA_STATIC}
              "-DARCHS=${CMAKE_OSX_ARCHITECTURES}" -DSIGNED=${GROOVYCHACHA_CODESIGN}
              -DBTI=${GROOVYCHACHA_BTI} -DREADELF=${CMAKE_READELF} -DOBJDUMP=${CMAKE_OBJDUMP}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_hardening.cmake)
  endif()
  # End-to-end tests: the real binary, on every OS the same way.
  add_executable(test_e2e test/test_e2e.cpp ${GROOVYCHACHA_TEST_OS_SOURCE})
  target_link_libraries(test_e2e PRIVATE groovychacha_core)
  if(MSVC)
    target_compile_options(test_e2e PRIVATE /wd4456)
  endif()
  set(GROOVYCHACHA_E2E_ARGS $<TARGET_FILE:groovychacha> ${CMAKE_CURRENT_SOURCE_DIR})
  if(GROOVYCHACHA_SANITIZE OR CMAKE_CROSSCOMPILING)
    # The sanitizers reserve address space (a limit would stop them), and QEMU user mode, which runs
    # the programs of a cross build, does not hold its guest to the limit.
    list(APPEND GROOVYCHACHA_E2E_ARGS --no-address-limit)
  endif()
  if(NOT GROOVYCHACHA_SANITIZE)
    # The residue scan (does a secret survive in the memory of the exited process?). The scan binary is
    # the program built so that exit_process searches the memory first (GROOVYCHACHA_RESIDUE_SCAN); it works
    # on every OS. The preload library does the same to the real binary and is Linux only. Both share
    # test/residue_core.cpp. A sanitizer brings its own allocator and shadow memory: no scan there.
    add_library(groovychacha_core_scan STATIC ${GROOVYCHACHA_CORE_SOURCES})
    target_include_directories(groovychacha_core_scan PUBLIC src)
    target_compile_definitions(groovychacha_core_scan PUBLIC GROOVYCHACHA_RESIDUE_SCAN)
    add_executable(groovychacha_scan src/main.cpp test/residue_core.cpp)
    target_link_libraries(groovychacha_scan PRIVATE groovychacha_core_scan)
    if(GROOVYCHACHA_STATIC)
      groovychacha_make_static(groovychacha_scan)
    endif()
    if(WIN32)
      target_link_libraries(groovychacha_core_scan PUBLIC bcrypt advapi32)
      if(MINGW)
        target_link_options(groovychacha_scan PRIVATE -municode)
      endif()
    endif()
    list(APPEND GROOVYCHACHA_E2E_ARGS --scan-exe $<TARGET_FILE:groovychacha_scan>)
    # The preload library is shown a shell of the build machine as its control, so not in a cross build.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT GROOVYCHACHA_STATIC AND NOT CMAKE_CROSSCOMPILING)
      add_library(residue_scan SHARED test/residue_scan.cpp test/residue_core.cpp)
      set_target_properties(residue_scan PROPERTIES PREFIX "" SUFFIX ".so" POSITION_INDEPENDENT_CODE ON)
      list(APPEND GROOVYCHACHA_E2E_ARGS --scan-lib $<TARGET_FILE:residue_scan>)
    endif()
  endif()
  add_test(NAME e2e COMMAND test_e2e ${GROOVYCHACHA_E2E_ARGS})

  # Constant-time check with Valgrind's Memcheck (ctgrind style, TESTING.md section 5); needs valgrind
  # on the machine the program is built for, so not in a cross build, and a binary without the
  # sanitizers, whose runtime Valgrind cannot run.
  find_program(GROOVYCHACHA_VALGRIND valgrind)
  include(CheckIncludeFileCXX)
  check_include_file_cxx(valgrind/memcheck.h GROOVYCHACHA_HAVE_MEMCHECK_H)
  if(GROOVYCHACHA_VALGRIND AND GROOVYCHACHA_HAVE_MEMCHECK_H AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND NOT GROOVYCHACHA_SANITIZE)
    add_executable(ct_valgrind test/ct_valgrind.cpp)
    target_link_libraries(ct_valgrind PRIVATE groovychacha_core)
    add_test(NAME ct_valgrind COMMAND ${GROOVYCHACHA_VALGRIND} --error-exitcode=99 --exit-on-first-error=no -q $<TARGET_FILE:ct_valgrind>)
    add_test(NAME ct_valgrind_detects_a_leak COMMAND ${GROOVYCHACHA_VALGRIND} --error-exitcode=99 -q $<TARGET_FILE:ct_valgrind> --leak)
    set_tests_properties(ct_valgrind_detects_a_leak PROPERTIES WILL_FAIL TRUE)
    set_tests_properties(ct_valgrind ct_valgrind_detects_a_leak PROPERTIES LABELS constant-time)
  endif()

  if(GROOVYCHACHA_TIMING_TESTS)
    add_executable(ct_timing test/ct_timing.cpp ${GROOVYCHACHA_TEST_OS_SOURCE})
    target_link_libraries(ct_timing PRIVATE groovychacha_core)
    add_test(NAME ct_timing COMMAND ct_timing ${GROOVYCHACHA_TIMING_SCALE})
    # Measures time: nothing else of this build runs beside it (ctest -j).
    set_tests_properties(ct_timing PROPERTIES LABELS constant-time RUN_SERIAL TRUE)
  endif()

  # The disassembly gate: conditional branches per function, enforced for the branch-free ones.
  if(GROOVYCHACHA_BASH AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME ct_branches COMMAND ${GROOVYCHACHA_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/tools/ct_branches.sh $<TARGET_FILE:groovychacha>)
    set_tests_properties(ct_branches PROPERTIES LABELS constant-time ENVIRONMENT "OBJDUMP=${CMAKE_OBJDUMP};SHA512=${GROOVYCHACHA_HAVE_SHA512}")
  endif()

  if(GROOVYCHACHA_REGENERATE_UNICODE)
    add_test(NAME unicode_check
      COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target check_unicode --config $<CONFIG>)
  endif()
endif()
