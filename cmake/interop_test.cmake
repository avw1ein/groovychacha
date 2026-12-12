# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The interop test of the s390x build (GROOVYCHACHA_BIG_ENDIAN_TEST, TESTING.md section 6): this build and a
# little-endian build each make the interop files in one directory, and each opens all of them.
#
#   cmake -DSOURCE=<source root> -DDIR=<empty directory to use>
#         -DSELF_E2E=<test_e2e> -DSELF_EXE=<groovychacha> -DSELF_LABEL=<label>
#         -DPEER_E2E=<test_e2e> -DPEER_EXE=<groovychacha> -DPEER_LABEL=<label> -P interop_test.cmake

foreach(v SOURCE DIR SELF_E2E SELF_EXE SELF_LABEL PEER_E2E PEER_EXE PEER_LABEL)
  if(NOT ${v})
    message(FATAL_ERROR "interop_test.cmake: -D${v}=... is missing")
  endif()
endforeach()
foreach(f SELF_E2E SELF_EXE PEER_E2E PEER_EXE)
  if(NOT EXISTS "${${f}}")
    message(FATAL_ERROR "interop_test.cmake: ${${f}} does not exist (build the peer first: cmake --build --preset ci)")
  endif()
endforeach()

file(REMOVE_RECURSE "${DIR}")
file(MAKE_DIRECTORY "${DIR}")

function(step what)
  execute_process(COMMAND ${ARGN} RESULT_VARIABLE rc)
  if(NOT rc EQUAL 0)
    message(FATAL_ERROR "interop: ${what} failed (${rc})")
  endif()
endfunction()

step("${SELF_LABEL} makes its files" "${SELF_E2E}" "${SELF_EXE}" "${SOURCE}" --interop-make "${DIR}" "${SELF_LABEL}")
step("${PEER_LABEL} makes its files" "${PEER_E2E}" "${PEER_EXE}" "${SOURCE}" --interop-make "${DIR}" "${PEER_LABEL}")
step("${SELF_LABEL} opens all files" "${SELF_E2E}" "${SELF_EXE}" "${SOURCE}" --interop-check "${DIR}" "${SELF_LABEL},${PEER_LABEL}")
step("${PEER_LABEL} opens all files" "${PEER_E2E}" "${PEER_EXE}" "${SOURCE}" --interop-check "${DIR}" "${SELF_LABEL},${PEER_LABEL}")
file(REMOVE_RECURSE "${DIR}")
