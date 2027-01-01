// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The platform layer for Linux and macOS. See platform.h. What differs on macOS is marked __APPLE__.

#ifdef __APPLE__
#define __STDC_WANT_LIB_EXT1__ 1  // for memset_s
#endif

#include "platform.h"

#include <alloca.h>
#include <cerrno>
#include <csetjmp>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

#if defined(__x86_64__)
#include <cpuid.h>
#endif

#ifdef __APPLE__
#include <mach/mach.h>
#include <sys/ptrace.h>
#include <sys/sysctl.h>
#else
#include <linux/capability.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

namespace {

// arm64: the data-independent timing mode (DIT, ARMv8.4) makes the CPU run the data-processing
// instructions in a time that does not depend on their operands. The program is single-threaded and
// the bit is never cleared. Without the feature the instruction is undefined, so ask first.
void enable_dit()
{
#if defined(__aarch64__)
#ifdef __APPLE__
  int has = 0;
  size_t len = sizeof has;
  if (sysctlbyname("hw.optional.arm.FEAT_DIT", &has, &len, nullptr, 0) != 0 || !has) return;
#else
  const unsigned long HWCAP_DIT_BIT = 1ul << 24;
  if (!(getauxval(AT_HWCAP) & HWCAP_DIT_BIT)) return;
#endif
  __asm__ __volatile__(".inst 0xd503415f");  // msr dit, #1; spelled as a number: older assemblers do not know the name
#endif
}

}  // namespace

// x86-64: AVX2 (CPUID leaf 7, EBX bit 5), with the 256-bit registers switched on by the OS: CPUID leaf 1,
// ECX bits 27 (OSXSAVE) and 28 (AVX), and bits 1 and 2 of XCR0. Other CPUs: false.
bool cpu_has_avx2()
{
#if defined(__x86_64__)
  unsigned a = 0, b = 0, c = 0, d = 0;
  if (!__get_cpuid(1, &a, &b, &c, &d) || (c & (3u << 27)) != (3u << 27)) return false;
  unsigned xcr0 = 0, high = 0;
  __asm__ __volatile__("xgetbv" : "=a"(xcr0), "=d"(high) : "c"(0));
  if ((xcr0 & 6u) != 6u) return false;
  return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 5)) != 0;
#else
  return false;
#endif
}

// x86-64: CPUID leaf 7, subleaf 1, EAX bit 0. The instructions work on the 256-bit registers, for which
// cpu_has_avx2 asks the OS. arm64: HWCAP bit 21 on Linux, FEAT_SHA512 on macOS. Other CPUs: false.
bool cpu_has_sha512()
{
#if defined(__x86_64__)
  unsigned a = 0, b = 0, c = 0, d = 0;
  if (!cpu_has_avx2() || !__get_cpuid_count(7, 0, &a, &b, &c, &d) || a < 1) return false;
  return __get_cpuid_count(7, 1, &a, &b, &c, &d) && (a & 1u) != 0;
#elif defined(__aarch64__) && defined(__APPLE__)
  // macOS 11 knows the feature by the second name only.
  int has = 0;
  size_t len = sizeof has;
  if (sysctlbyname("hw.optional.arm.FEAT_SHA512", &has, &len, nullptr, 0) == 0) return has != 0;
  len = sizeof has;
  return sysctlbyname("hw.optional.armv8_2_sha512", &has, &len, nullptr, 0) == 0 && has != 0;
#elif defined(__aarch64__)
  const unsigned long HWCAP_SHA512_BIT = 1ul << 21;
  return (getauxval(AT_HWCAP) & HWCAP_SHA512_BIT) != 0;
#else
  return false;
#endif
}

void secure_zero(void *p, size_t n)
{
  if (!n) return;
#ifdef __APPLE__
  memset_s(p, n, 0, n);
#else
  explicit_bzero(p, n);
#endif
}

bool os_random(uint8_t *p, size_t n)
{
#ifdef __APPLE__
  while (n > 0) {
    size_t k = n < 256 ? n : 256;  // getentropy takes at most 256 bytes
    if (getentropy(p, k) != 0) return false;
    p += k;
    n -= k;
  }
#else
  while (n > 0) {
    ssize_t k = getrandom(p, n, 0);
    if (k < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    p += k;
    n -= (size_t)k;
  }
#endif
  return true;
}

FileHandle open_input(const std::string &name, uint64_t *size)
{
  int fd = open(name.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NO_FILE;
  struct stat st;
  if (fstat(fd, &st) != 0 || S_ISDIR(st.st_mode)) {
    close(fd);
    return NO_FILE;
  }
  *size = S_ISREG(st.st_mode) && st.st_size >= 0 ? (uint64_t)st.st_size : UNKNOWN_SIZE;
  return fd;
}

int64_t read_input(FileHandle f, uint8_t *p, size_t n)
{
  for (;;) {
    ssize_t k = read((int)f, p, n);
    if (k >= 0) return k;
    if (errno != EINTR) return -1;
  }
}

FileHandle open_output(const std::string &name)
{
  int fd = open(name.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
  return fd < 0 ? NO_FILE : fd;
}

namespace {

// Catches a signal that has its default action, for as long as a handler of this file needs it.
void hook(int sig, void (*handler)(int), struct sigaction &old, bool &hooked)
{
  struct sigaction cur;
  hooked = false;
  // A signal that is ignored or caught already is the caller's choice (nohup, a wrapper): leave it.
  if (sigaction(sig, nullptr, &cur) != 0 || cur.sa_handler != SIG_DFL || (cur.sa_flags & SA_SIGINFO)) return;
  struct sigaction sa;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;  // no SA_RESTART: a read in progress returns and is repeated
  sa.sa_handler = handler;
  hooked = sigaction(sig, &sa, &old) == 0;
}

// The signals that end the process while the output is written: from the keyboard and the session, and
// the limits on the size of a file and on CPU time.
const int OUTPUT_SIGNALS[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGXFSZ, SIGXCPU };
const int OUTPUT_SIGNAL_COUNT = sizeof OUTPUT_SIGNALS / sizeof OUTPUT_SIGNALS[0];

// The file of an output that is being written. After a decryption it holds plaintext, so a run that
// ends before the output is complete must not leave it behind. On Linux the file has no name while it
// is written (O_TMPFILE): whatever ends the process then, SIGKILL included, the system frees the file.
// close_file gives the complete file its temporary name, and commit_output the name of the target
// right after. Where the file system has no such files, or /proc is not there to name the file with,
// the file carries the temporary name from the start, and a signal that ends the process removes it.
struct PendingOutput {
  std::string temp;  // not changed while armed is set: the handler reads it
  volatile sig_atomic_t armed;
  volatile sig_atomic_t named;  // temp is the name of this file: the handler removes it
  bool unnamed;                 // unnamed_fd is a file that waits for its name
  int unnamed_fd;
  int fd;                       // the temporary file that is being written, -1 if none; valid while armed is set
  struct sigaction old[OUTPUT_SIGNAL_COUNT];
  bool hooked[OUTPUT_SIGNAL_COUNT];
};
PendingOutput pending_output;

// Removes the temporary file, then the signal takes its default action. Async-signal-safe calls only.
void on_output_end(int sig)
{
  if (pending_output.armed && pending_output.named) unlink(pending_output.temp.c_str());
  struct sigaction dfl;
  sigemptyset(&dfl.sa_mask);
  dfl.sa_flags = 0;
  dfl.sa_handler = SIG_DFL;
  sigaction(sig, &dfl, nullptr);
  raise(sig);  // pending until this handler returns, then terminates the process
}

void guard_output(const std::string &temp_name, bool named)
{
  pending_output.temp = temp_name;
  pending_output.named = named;
  pending_output.armed = 1;
  for (int i = 0; i < OUTPUT_SIGNAL_COUNT; i++) hook(OUTPUT_SIGNALS[i], on_output_end, pending_output.old[i], pending_output.hooked[i]);
}

// Once the temporary file has become the target or has been removed.
void unguard_output()
{
  if (!pending_output.armed) return;
  pending_output.armed = 0;
  pending_output.named = 0;
  pending_output.unnamed = false;
  pending_output.fd = -1;
  for (int i = 0; i < OUTPUT_SIGNAL_COUNT; i++)
    if (pending_output.hooked[i]) sigaction(OUTPUT_SIGNALS[i], &pending_output.old[i], nullptr);
}

// A target that is no regular file is written to as it is. A device is there because the system put it
// there (/dev/null). A FIFO anyone can make, and in a directory that others can write, someone else's
// FIFO under the name of the output would hand the plaintext to its maker: it must be the caller's own
// or root's. Nothing else is written to.
bool direct_target(const struct stat &st)
{
  if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) return true;
  return S_ISFIFO(st.st_mode) && (st.st_uid == geteuid() || st.st_uid == 0);
}

#ifdef O_TMPFILE
// The name under which /proc has a descriptor of this process.
std::string proc_fd(int fd)
{
  return "/proc/self/fd/" + std::to_string(fd);
}
#endif

// A file without a name in dir, and in temp_name the name that close_file gives it. -1 where that
// cannot be: a file system without such files, no /proc to name the file with, no random bytes.
int open_unnamed(const std::string &dir, std::string &temp_name)
{
#ifdef O_TMPFILE
  static const char ALNUM[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  uint8_t r[6];
  if (!os_random(r, sizeof r)) return -1;
  int fd = open(dir.empty() ? "/" : dir.c_str(), O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
  if (fd < 0) return -1;
  struct stat st;
  if (fchmod(fd, 0600) != 0 || lstat(proc_fd(fd).c_str(), &st) != 0) {
    close(fd);
    return -1;
  }
  temp_name = dir + "/.groovychacha.tmp.";
  for (uint8_t b : r) temp_name += ALNUM[b % 62];
  return fd;
#else
  (void)dir;
  (void)temp_name;
  return -1;
#endif
}

}  // namespace

FileHandle open_output(const std::string &name, std::string &temp_name)
{
  temp_name.clear();
  struct stat st;
  if (lstat(name.c_str(), &st) == 0) {
    if (S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode)) return NO_FILE;
    if (!S_ISREG(st.st_mode)) {
      if (!direct_target(st)) return NO_FILE;  // before the open, which waits for the reader of a FIFO
      int fd = open(name.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) return NO_FILE;
      // What was opened must pass as well: the name may have become something else in between, and a
      // regular file opened this way would not be truncated.
      if (fstat(fd, &st) != 0 || !direct_target(st)) {
        close(fd);
        return NO_FILE;
      }
      return fd;
    }
  }

  const size_t slash = name.rfind('/');
  const std::string dir = slash == std::string::npos ? "." : name.substr(0, slash);
  int fd = open_unnamed(dir, temp_name);
  if (fd >= 0) {
    pending_output.unnamed_fd = fd;
    pending_output.unnamed = true;
    pending_output.fd = fd;
    guard_output(temp_name, false);
    return fd;
  }
  temp_name = dir + "/.groovychacha.tmp.XXXXXX";
  std::vector<char> pattern(temp_name.begin(), temp_name.end());
  pattern.push_back('\0');
  fd = mkstemp(pattern.data());
  if (fd < 0) { temp_name.clear(); return NO_FILE; }
  temp_name.assign(pattern.data());
  if (fchmod(fd, 0600) != 0) {
    close(fd);
    unlink(temp_name.c_str());
    temp_name.clear();
    return NO_FILE;
  }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  pending_output.fd = fd;
  guard_output(temp_name, true);
  return fd;
}

bool commit_output(const std::string &temp_name, const std::string &target)
{
  if (temp_name.empty() || rename(temp_name.c_str(), target.c_str()) != 0) return false;
  pending_output.named = 0;  // the name is gone: a signal has nothing to remove
  // The directory too, so that the new name is on the disk. Best effort: the file is complete and in place.
  const size_t slash = target.rfind('/');
  const std::string dir = slash == std::string::npos ? "." : slash == 0 ? "/" : target.substr(0, slash);
  int d = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (d >= 0) {
    fsync(d);
    close(d);
  }
  unguard_output();
  return true;
}

void remove_output(const std::string &temp_name)
{
  // A file that never got its name goes with its descriptor, and the name may be someone else's file.
  if (!temp_name.empty() && pending_output.named) unlink(temp_name.c_str());
  unguard_output();
}

bool write_output(FileHandle f, const uint8_t *p, size_t n)
{
  for (size_t off = 0; off < n;) {
    ssize_t k = write((int)f, p + off, n - off);
    if (k < 0) {
      if (errno == EINTR) continue;
      if (pending_output.unnamed && pending_output.unnamed_fd == (int)f) pending_output.unnamed = false;  // incomplete: it gets no name
      if (pending_output.fd == (int)f) pending_output.fd = -1;  // and is not flushed
      return false;
    }
    off += (size_t)k;
  }
  return true;
}

namespace {

// The data of the output must be on the disk before the file gets its name and replaces the target: a
// rename that reaches the disk before the data leaves an empty or partial output after a power failure.
bool flush_file(int fd)
{
#ifdef __APPLE__
  if (fcntl(fd, F_FULLFSYNC) == 0) return true;  // fsync alone leaves the data in the cache of the drive
#endif
  for (;;) {
    if (fsync(fd) == 0) return true;
    if (errno != EINTR) return errno == EINVAL;  // EINVAL: this file system cannot flush, which is no failed write
  }
}

}  // namespace

bool close_file(FileHandle f)
{
  bool ok = true;
  if (pending_output.armed && pending_output.fd == (int)f) {
    pending_output.fd = -1;
    if (!flush_file((int)f)) {
      ok = false;
      pending_output.unnamed = false;  // not on the disk: it gets no name
    }
  }
#ifdef O_TMPFILE
  if (pending_output.unnamed && pending_output.unnamed_fd == (int)f) {
    // The complete output gets its temporary name. linkat never replaces a file, so a name that is
    // taken fails here. The second form needs no /proc, and Linux 6.10 or CAP_DAC_READ_SEARCH.
    pending_output.unnamed = false;
    pending_output.named = 1;  // before the name is there: a signal in between must remove it
    const char *temp = pending_output.temp.c_str();
    ok = linkat(AT_FDCWD, proc_fd((int)f).c_str(), AT_FDCWD, temp, AT_SYMLINK_FOLLOW) == 0 ||
         linkat((int)f, "", AT_FDCWD, temp, AT_EMPTY_PATH) == 0;
    if (!ok) pending_output.named = 0;
  }
#endif
  return close((int)f) == 0 && ok;
}

bool same_file(const std::string &a, const std::string &b)
{
  struct stat s1, s2;
  return stat(a.c_str(), &s1) == 0 && stat(b.c_str(), &s2) == 0 && s1.st_dev == s2.st_dev && s1.st_ino == s2.st_ino;
}

bool readable_by_others(const std::string &name)
{
  struct stat st;
  return stat(name.c_str(), &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & (S_IRGRP | S_IROTH)) != 0;
}

uint64_t available_memory()
{
  uint64_t avail = UINT64_MAX;
#ifdef __APPLE__
  // Free pages and the ones the system can reclaim at once.
  vm_statistics64_data_t vm;
  mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
  vm_size_t page = 0;
  if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&vm, &count) == KERN_SUCCESS &&
      host_page_size(mach_host_self(), &page) == KERN_SUCCESS)
    avail = ((uint64_t)vm.free_count + vm.inactive_count + vm.purgeable_count) * page;
#else
  if (FILE *f = fopen("/proc/meminfo", "r")) {
    char line[128];
    while (fgets(line, sizeof line, f)) {
      unsigned long long kb;
      if (sscanf(line, "MemAvailable: %llu kB", &kb) == 1) { avail = kb * 1024ull; break; }
    }
    fclose(f);
  }
  if (avail == UINT64_MAX) {
    long pages = sysconf(_SC_AVPHYS_PAGES), psize = sysconf(_SC_PAGESIZE);
    if (pages > 0 && psize > 0) avail = (uint64_t)pages * (uint64_t)psize;
  }
  if (FILE *cg = fopen("/proc/self/cgroup", "r")) {
    char line[512];
    std::string path;
    while (fgets(line, sizeof line, cg))
      if (strncmp(line, "0::", 3) == 0) {
        path = line + 3;
        if (!path.empty() && path.back() == '\n') path.pop_back();
        break;
      }
    fclose(cg);
    if (!path.empty() && path[0] == '/') {
      std::string dir = "/sys/fs/cgroup" + path;
      for (;;) {
        FILE *m = fopen((dir + "/memory.max").c_str(), "r");
        FILE *c = fopen((dir + "/memory.current").c_str(), "r");
        if (m && c) {
          char max_text[32];
          unsigned long long max = UINT64_MAX, current = 0;
          if (fgets(max_text, sizeof max_text, m) && strcmp(max_text, "max\n") != 0)
            sscanf(max_text, "%llu", &max);
          unsigned long long used;
          if (fscanf(c, "%llu", &used) == 1) current = used;
          uint64_t limit = max == UINT64_MAX ? UINT64_MAX : (current < max ? max - current : 0);
          if (limit < avail) avail = limit;
        }
        if (m) fclose(m);
        if (c) fclose(c);
        if (dir == "/sys/fs/cgroup") break;
        const size_t slash = dir.rfind('/');
        dir.resize(slash == std::string::npos ? 0 : slash);
        if (dir.empty()) dir = "/sys/fs/cgroup";
      }
    }
  }
#endif
  struct rlimit rl;
  for (auto res : { RLIMIT_AS, RLIMIT_DATA })
    if (getrlimit(res, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < avail) avail = rl.rlim_cur;
  return avail;
}

void harden_process()
{
  enable_dit();
  const rlimit nocore = { 0, 0 };
  setrlimit(RLIMIT_CORE, &nocore);
#ifdef __APPLE__
  // No debugger can attach afterwards, and a process that is being debugged already exits (ENOTSUP).
  // Not a boundary: root can still read the process.
  ptrace(PT_DENY_ATTACH, 0, nullptr, 0);
#else
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

void exit_process(int code)
{
#ifdef GROOVYCHACHA_RESIDUE_SCAN
  residue_scan_at_exit();
#endif
  _exit(code);
}

namespace {

const size_t MAPPED_MIN = 64 * 1024;  // from here on a block gets a mapping of its own

size_t page_size()
{
  long ps = sysconf(_SC_PAGESIZE);
  return ps > 0 ? (size_t)ps : 4096;
}

size_t round_up(size_t n, size_t unit) { return (n + unit - 1) / unit * unit; }

void *map_pages(size_t n)
{
  void *p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) throw std::bad_alloc();
#ifdef MADV_DONTDUMP
  madvise(p, n, MADV_DONTDUMP);
#endif
  return p;
}

#ifdef __linux__
#ifndef SYS_memfd_secret
#define SYS_memfd_secret 447
#endif

const size_t SECRET_MIN = 1 << 20;  // a smaller secret is not worth taking pages out of the kernel's direct map

bool has_ipc_lock()
{
  __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
  __user_cap_data_struct data[2] = {};
  return syscall(SYS_capget, &head, data) == 0 && (data[CAP_IPC_LOCK / 32].effective >> (CAP_IPC_LOCK % 32) & 1);
}

// The kernel counts a secret mapping against RLIMIT_MEMLOCK like mlock, and past it the first touch of
// a page is a SIGBUS rather than an error.
bool may_lock(size_t len)
{
  rlimit rl;
  if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0 && (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur >= len)) return true;
  return has_ipc_lock();
}

sigjmp_buf bus_jump;

void on_bus(int) { siglongjmp(bus_jump, 1); }

// Touches every page of the mapping, so that a refusal by the kernel shows here instead of in the
// middle of the key derivation; false if one page was refused.
bool touch_pages(void *p, size_t len, size_t page)
{
  struct sigaction sa, old;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_bus;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGBUS, &sa, &old) != 0) return false;
  volatile bool ok = true;
  if (sigsetjmp(bus_jump, 1) == 0) {
    for (size_t off = 0; off < len; off += page) ((volatile uint8_t *)p)[off] = 0;
  } else {
    ok = false;
  }
  sigaction(SIGBUS, &old, nullptr);
  return ok;
}
#endif

// Faults in `window` bytes of stack below this frame, then locks them together with the page that
// holds this frame; the caller's frame, which holds the long-lived secrets, is above it.
__attribute__((noinline)) bool lock_stack_window(size_t window, size_t page)
{
  volatile uint8_t *low = (volatile uint8_t *)alloca(window);
  for (size_t off = window; off >= page; off -= page) low[off - 1] = 0;  // top down: the stack grows downwards
  low[0] = 0;
  uintptr_t lo = ((uintptr_t)low + page - 1) & ~(uintptr_t)(page - 1);
  uintptr_t hi = ((uintptr_t)__builtin_frame_address(0) | (page - 1)) + 1;
  return mlock((void *)lo, hi - lo) == 0;
}

// The stack window that lock_stack locks and scrub_stack wipes: 256 KiB, less under a small stack limit.
size_t stack_window(size_t page)
{
  size_t cap = 256 * 1024;
  rlimit rl;
  if (getrlimit(RLIMIT_STACK, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur / 4 < cap) cap = rl.rlim_cur / 4;
  return cap / page * page;
}

__attribute__((noinline)) void wipe_below(size_t window)
{
  wipe(alloca(window), window);
}

}  // namespace

void *secure_alloc(size_t n)
{
  if (n == 0) n = 1;
  if (n >= MAPPED_MIN) return map_pages(round_up(n, page_size()));
  void *p = malloc(n);
  if (!p) throw std::bad_alloc();
  return p;
}

void secure_free(void *p, size_t n) noexcept
{
  if (!p) return;
  if (n == 0) n = 1;
  if (n >= MAPPED_MIN) {
    size_t len = round_up(n, page_size());
    wipe(p, len);
    munmap(p, len);
  } else {
    wipe(p, n);
    free(p);
  }
}

void *locked_alloc(size_t n)
{
  size_t len = round_up(n ? n : 1, page_size());
  void *p = map_pages(len);
  mlock(p, len);  // best effort: past RLIMIT_MEMLOCK the block stays unlocked, but is still wiped and not dumped
  return p;
}

void locked_free(void *p, size_t n) noexcept
{
  if (!p) return;
  size_t len = round_up(n ? n : 1, page_size());
  wipe(p, len);
  munlock(p, len);
  munmap(p, len);
}

bool lock_memory(void *p, size_t n)
{
  size_t page = page_size();
  uintptr_t lo = (uintptr_t)p & ~(uintptr_t)(page - 1);
  uintptr_t hi = round_up((uintptr_t)p + n, page);
  if (mlock((void *)lo, hi - lo) == 0) return true;
  munlock((void *)lo, hi - lo);
  return false;
}

void *secret_map(size_t n)
{
#if defined(__linux__) && defined(SYS_memfd_secret)
  if (n < SECRET_MIN) return nullptr;
  const size_t page = page_size(), len = round_up(n, page);
  if (!may_lock(len)) return nullptr;
  int fd = (int)syscall(SYS_memfd_secret, (unsigned)O_CLOEXEC);  // ENOSYS before Linux 5.14, EPERM under some seccomp filters
  if (fd < 0) return nullptr;
  void *p = MAP_FAILED;
  if (ftruncate(fd, (off_t)len) == 0) p = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);  // the mapping keeps the pages
  if (p == MAP_FAILED) return nullptr;
  if (!touch_pages(p, len, page)) {
    munmap(p, len);
    return nullptr;
  }
  return p;
#else
  (void)n;
  return nullptr;
#endif
}

bool lock_required()
{
  const char *v = getenv("GROOVYCHACHA_REQUIRE_LOCK");
  return v && v[0] == '1' && v[1] == '\0';
}

bool argon2i_requested()
{
  const char *v = getenv("GROOVYCHACHA_ARGON2I");
  return v && v[0] == '1' && v[1] == '\0';
}

bool argon2id_requested()
{
  const char *v = getenv("GROOVYCHACHA_ARGON2ID");
  return v && v[0] == '1' && v[1] == '\0';
}

std::string level_requested()
{
  const char *v = getenv("GROOVYCHACHA_LEVEL");
  if (!v) return std::string();
  std::string r(v);
  for (char c : r)
    if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) return "?";
  return r.size() > 15 ? "?" : r;
}



void lock_stack()
{
  size_t page = page_size();
  for (size_t w = stack_window(page); w >= 4 * page; w = w / 2 / page * page)
    if (lock_stack_window(w, page)) return;
}

void scrub_stack()
{
  size_t page = page_size();
  size_t w = stack_window(page);
  if (w >= 4 * page) wipe_below(w);
}

void write_message(MessageStream stream, const std::string &text)
{
  const int fd = stream == MSG_OUT ? STDOUT_FILENO : STDERR_FILENO;
  for (size_t off = 0; off < text.size();) {
    ssize_t k = write(fd, text.data() + off, text.size() - off);
    if (k < 0) {
      if (errno == EINTR) continue;
      return;  // nowhere to report a failure to report
    }
    off += (size_t)k;
  }
}

bool stdin_is_terminal()
{
  return isatty(STDIN_FILENO);
}

namespace {

// The signals that end or stop the process while the phrase is typed.
const int PROMPT_SIGNALS[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP };
const int PROMPT_SIGNAL_COUNT = sizeof PROMPT_SIGNALS / sizeof PROMPT_SIGNALS[0];

// What the signal handlers need; they may only use async-signal-safe calls.
struct Prompt {
  termios saved;  // the mode before the prompt
  termios quiet;  // the same without echo
  struct sigaction old[PROMPT_SIGNAL_COUNT];
  bool hooked[PROMPT_SIGNAL_COUNT];
  struct sigaction old_cont;
  bool cont_hooked;
};
Prompt prompt;

void on_prompt_end(int sig);

void hook_prompt_signal(int i)
{
  hook(PROMPT_SIGNALS[i], on_prompt_end, prompt.old[i], prompt.hooked[i]);
}

// The typed part of the phrase must not reach the next program that reads the terminal, and the
// terminal must not stay without echo: both are undone, then the signal takes its default action.
void on_prompt_end(int sig)
{
  tcflush(STDIN_FILENO, TCIFLUSH);
  tcsetattr(STDIN_FILENO, TCSANOW, &prompt.saved);
  struct sigaction dfl;
  sigemptyset(&dfl.sa_mask);
  dfl.sa_flags = 0;
  dfl.sa_handler = SIG_DFL;
  sigaction(sig, &dfl, nullptr);
  raise(sig);  // pending until this handler returns, then terminates or stops the process
}

// After a stop (Ctrl+Z, then fg) the prompt goes on: echo off again and the stop signal caught again.
void on_prompt_continue(int)
{
  tcsetattr(STDIN_FILENO, TCSANOW, &prompt.quiet);
  for (int i = 0; i < PROMPT_SIGNAL_COUNT; i++)
    if (prompt.hooked[i] && PROMPT_SIGNALS[i] == SIGTSTP) hook_prompt_signal(i);
}

// Puts the terminal back in its old mode however the scope is left. failed: it is a terminal and the
// echo could not be switched off, so nothing may be typed into it.
struct NoEcho {
  bool on;
  bool failed;
  explicit NoEcho(bool tty) : on(tty), failed(false)
  {
    if (!on) return;
    if (tcgetattr(STDIN_FILENO, &prompt.saved) != 0) { on = false; failed = true; return; }
    prompt.quiet = prompt.saved;
    prompt.quiet.c_lflag &= ~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &prompt.quiet) != 0) { on = false; failed = true; return; }
    for (int i = 0; i < PROMPT_SIGNAL_COUNT; i++) hook_prompt_signal(i);
    hook(SIGCONT, on_prompt_continue, prompt.old_cont, prompt.cont_hooked);
  }
  ~NoEcho()
  {
    if (!on) return;
    tcsetattr(STDIN_FILENO, TCSANOW, &prompt.saved);
    for (int i = 0; i < PROMPT_SIGNAL_COUNT; i++)
      if (prompt.hooked[i]) sigaction(PROMPT_SIGNALS[i], &prompt.old[i], nullptr);
    if (prompt.cont_hooked) sigaction(SIGCONT, &prompt.old_cont, nullptr);
    write_message(MSG_ERR, "\n");
  }
};

}  // namespace

// Reads with read(2) a byte at a time, so that no stdio buffer holds a copy of the phrase.
bool read_secret_line(const char *prompt, SecretBuf &s)
{
  write_message(MSG_ERR, prompt);
  NoEcho noecho(stdin_is_terminal());
  s.clear();
  if (noecho.failed) return false;
  s.reserve(PHRASE_LINE_MAX + 2);  // the longest line that is kept, so the buffer never grows
  uint8_t c = 0;
  bool eof = false;
  for (;;) {
    ssize_t k = read(STDIN_FILENO, &c, 1);
    if (k < 0 && errno == EINTR) continue;
    if (k < 0) {
      wipe(&c, sizeof c);
      return false;
    }
    if (k <= 0) { eof = true; break; }
    if (c == '\n') break;
    // A longer line is read to its end and not kept: with two bytes more than a phrase may have,
    // canonical_phrase sees that it is too long, also when a CR ends it.
    if (s.size() < PHRASE_LINE_MAX + 2) s.push_back(c);
  }
  wipe(&c, sizeof c);
  return !(eof && s.empty());
}
