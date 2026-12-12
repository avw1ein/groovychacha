# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Cross build for Linux on s390x, a big-endian CPU, with the GNU cross compiler of the distribution
# (Debian and Ubuntu: g++-s390x-linux-gnu, which brings its own C library in /usr/s390x-linux-gnu). A test
# build only (GROOVYCHACHA_BIG_ENDIAN_TEST): the programs run under QEMU user mode (qemu-user and
# qemu-user-binfmt); QEMU_LD_PREFIX, set by the test preset, tells it where the s390x C library is.
# Used by the preset s390x (CMakePresets.json).

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR s390x)
set(CMAKE_CXX_COMPILER s390x-linux-gnu-g++)
set(CMAKE_FIND_ROOT_PATH /usr/s390x-linux-gnu)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_CROSSCOMPILING_EMULATOR qemu-s390x;-L;/usr/s390x-linux-gnu)
