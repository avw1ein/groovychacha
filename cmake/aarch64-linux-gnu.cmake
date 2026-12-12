# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# Cross build for Linux on arm64 with the GNU cross compiler of the distribution (Debian and Ubuntu:
# g++-aarch64-linux-gnu, which brings its own C library in /usr/aarch64-linux-gnu). The tests run the
# arm64 programs through QEMU user mode (Debian and Ubuntu: qemu-user and qemu-user-binfmt), which
# also starts the program for test_e2e; QEMU_LD_PREFIX, set by the test presets, tells it where the
# arm64 C library is. Used by the presets arm64 and arm64-debug (CMakePresets.json).

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_CXX_COMPILER aarch64-linux-gnu-g++)
set(CMAKE_FIND_ROOT_PATH /usr/aarch64-linux-gnu)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_CROSSCOMPILING_EMULATOR qemu-aarch64;-L;/usr/aarch64-linux-gnu)
