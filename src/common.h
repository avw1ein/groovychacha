// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstddef>
#include <cstdint>
#include <new>
#include <string>
#include <vector>

#include "version.h"

static_assert(sizeof(void *) == 8, "GroovyChaCha is for 64-bit targets only");
#if defined(GROOVYCHACHA_BIG_ENDIAN_TEST)
#if !defined(__s390x__) || !defined(__linux__)
#error "GROOVYCHACHA_BIG_ENDIAN_TEST is for the s390x test build only (CMakePresets.json, preset s390x)"
#endif
#elif !(defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64)) || !(defined(__linux__) || defined(__APPLE__) || defined(_WIN32))
#error "GroovyChaCha is for Linux, macOS and Windows on x86-64 and arm64 only"
#endif

// For the functions whose stack frame must stay apart from their caller's (see main.cpp).
#if defined(_MSC_VER)
#define GROOVYCHACHA_NOINLINE __declspec(noinline)
#else
#define GROOVYCHACHA_NOINLINE __attribute__((noinline))
#endif

// Backing store of the allocators below, implemented by the platform layer (platform.h). Both
// wipe the whole block before it is released, so a vector that grows, shrinks or is destroyed
// never leaves a copy of its contents behind. Blocks of 64 KiB and more get their own mapping
// and are excluded from core dumps.
void *secure_alloc(size_t n);
void secure_free(void *p, size_t n) noexcept;
// For small secrets: a private mapping of whole pages, locked in RAM (best effort, limited by
// RLIMIT_MEMLOCK) and excluded from core dumps.
void *locked_alloc(size_t n);
void locked_free(void *p, size_t n) noexcept;

template <class T>
struct SecureAllocator {
  typedef T value_type;
  SecureAllocator() noexcept {}
  template <class U> SecureAllocator(const SecureAllocator<U> &) noexcept {}
  T *allocate(size_t n)
  {
    if (n > SIZE_MAX / sizeof(T)) throw std::bad_alloc();
    return static_cast<T *>(secure_alloc(n * sizeof(T)));
  }
  void deallocate(T *p, size_t n) noexcept { secure_free(p, n * sizeof(T)); }
};
template <class T, class U> bool operator==(const SecureAllocator<T> &, const SecureAllocator<U> &) { return true; }
template <class T, class U> bool operator!=(const SecureAllocator<T> &, const SecureAllocator<U> &) { return false; }

template <class T>
struct LockedAllocator {
  typedef T value_type;
  LockedAllocator() noexcept {}
  template <class U> LockedAllocator(const LockedAllocator<U> &) noexcept {}
  T *allocate(size_t n)
  {
    if (n > SIZE_MAX / sizeof(T)) throw std::bad_alloc();
    return static_cast<T *>(locked_alloc(n * sizeof(T)));
  }
  void deallocate(T *p, size_t n) noexcept { locked_free(p, n * sizeof(T)); }
};
template <class T, class U> bool operator==(const LockedAllocator<T> &, const LockedAllocator<U> &) { return true; }
template <class T, class U> bool operator!=(const LockedAllocator<T> &, const LockedAllocator<U> &) { return false; }

// Data (plaintext, ciphertext) and small secrets (phrase, derived keys). Neither is a std::string,
// whose short-string buffer lives inside the object and is not wiped when it is destroyed.
typedef std::vector<uint8_t, SecureAllocator<uint8_t>> Buf;
typedef std::vector<uint8_t, LockedAllocator<uint8_t>> SecretBuf;

// A phrase holds 20 to 1000 characters (code points) in its canonical form (text.h), and the line
// that it is read from at most 16 bytes for every character it may hold.
enum { PHRASE_MIN = 20, PHRASE_MAX = 1000, PHRASE_LINE_MAX = 16 * PHRASE_MAX };

// A container of format 1.0.0 or 1.2.0:
//   magic | log2(memory in KiB), passes, lanes, variant | salt | nonce | ciphertext | HMAC-SHA-256 tag
// The key K is KEY_LEN bytes: four lines of a key file, or the output of Argon2 for a phrase.
enum { SALT_LEN = 16, TAG_LEN = 32, NL = 4, KEY_LEN = 8 * NL, BLOCK_LEN = 32, NONCE_LEN = 12 };
enum { HDR_LEN = 4 + 4 + SALT_LEN + NONCE_LEN };  // magic, the four KDF bytes, salt, nonce
// A container of format 1.3.0, with a nonce for each of its three ChaCha20 streams:
//   magic | log2(memory in KiB), passes, lanes, variant | salt | nonce A | nonce B | nonce C | ciphertext | HMAC-SHA-512 tag
// The key K is KEY_LEN_130 bytes: eight lines of a key file, or the output of Argon2 for a phrase.
enum { SALT_LEN_130 = 32, TAG_LEN_130 = 64, NL_130 = 8, KEY_LEN_130 = 8 * NL_130, BLOCK_LEN_130 = 64, STREAMS_130 = 3 };
enum { HDR_LEN_130 = 4 + 4 + SALT_LEN_130 + STREAMS_130 * NONCE_LEN };  // magic, the four KDF bytes, salt, three nonces
// A container of format 1.4.0 has the sizes of format 1.3.0 and one more byte in its header, n, after the KDF bytes:
//   magic | log2(memory in KiB), passes, lanes, variant | n | salt | nonce A | nonce B | nonce C | ciphertext | HMAC-SHA-512 tag
// Its blocks go in segments of 2^n blocks, and the three ChaCha20 keys of a segment serve all its blocks.
enum { HDR_LEN_140 = 4 + 4 + 1 + SALT_LEN_130 + STREAMS_130 * NONCE_LEN };  // magic, the four KDF bytes, n, salt, three nonces
// The n that each level writes, and the largest n that a file may hold: decryption takes 0 to N_MAX_140.
enum { LEVEL_MAX = 0, LEVEL_HIGH = 5, LEVEL_MEDIUM = 8, N_MAX_140 = 16 };
// The level that encryption writes when nothing asks for one.
static const unsigned DEFAULT_LEVEL = LEVEL_MEDIUM;

// Formats 1.0.0 and 1.2.0 differ in their name, which is in every label of their keys and tweaks, in their
// magic, and in the message of a tweak, which holds the salt in format 1.2.0 (groovychacha_cipher.h).
// Format 1.3.0 has keys, a cipher and sizes of its own, and format 1.4.0 those of format 1.3.0 with segments.
enum Format { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 };
struct FormatInfo {
  const char *name;     // hashed into the keys and written in the e-mail tag lines
  const char *version;  // the value of format= and of GROOVYCHACHA_FORMAT
  const char *magic;    // the first four bytes of a container
  bool salt_in_tweak;   // the message of a tweak or a block key holds the salt (formats 1.2.0, 1.3.0 and 1.4.0)
  int keys;             // the keys of a key file: NL or NL_130
  size_t salt_len;
  size_t nonces;        // one, or one for each stream
  size_t block_len;
  size_t hdr_len;       // magic, the four KDF bytes, n in format 1.4.0, salt, nonces
  size_t tag_len;
};
const FormatInfo &format_info(Format format);
// The format whose magic the four bytes at p are; false if they are the magic of none.
bool format_of_magic(const uint8_t *p, Format *format);
// The format whose version v is, exactly ("1.0.0", "1.2.0", "1.3.0", "1.4.0"); false if it names none.
bool format_of_version(const std::string &v, Format *format);
// The format that encryption writes when neither format= nor GROOVYCHACHA_FORMAT asks for one.
static const Format DEFAULT_FORMAT = FORMAT_130;

enum { KDF_ARGON2ID = 0, KDF_ARGON2I = 1 };  // the variant byte of the header
struct KdfParams { uint32_t logm, t, p, variant; };
static const KdfParams ARGON2ID_KDF = { 21, 1, 4, KDF_ARGON2ID };  // 2 GiB of memory per guess (RFC 9106 first recommendation)
// Data-independent memory addressing for hosts that share a CPU with untrusted code; it needs more passes
// to hold the same ground against time-memory trade-offs (RFC 9106 section 7.2).
static const KdfParams ARGON2I_KDF = { 21, 6, 4, KDF_ARGON2I };
// What a phrase goes through when neither `argon2i` nor `argon2id` (nor one of their variables) asks.
static const KdfParams DEFAULT_KDF = ARGON2I_KDF;
// The four KDF bytes of a container made with a key file. No KDF runs for it and nothing reads them,
// but they are part of what the tag covers and must be parameters that kdf_written accepts.
static const KdfParams KEYFILE_KDF = ARGON2ID_KDF;
static const uint64_t MAX_KDF_BYTES = 1ull << 31;

// Names the file or argument that the next errorexit message refers to.
extern std::string errarg;

// Thrown by errorexit and caught in main, so that every destructor between the failure and main
// runs and wipes its secrets; exit() would skip them.
struct ExitError { int code; };

// Prints the message of error `numer` to stderr.
void report_error(int numer);
// report_error, then throw ExitError.
[[noreturn]] void errorexit(int numer);

Buf readfile(const std::string &name);
// The same into locked memory, for a file that holds a secret (the key file).
SecretBuf readsecretfile(const std::string &name);
void writefile(const std::string &name, const Buf &data);
// Throws ExitError{14} if the system random generator fails.
void randbytes(uint8_t *p, size_t n);
// Zeroises memory in a way the compiler will not remove.
void wipe(void *p, size_t n);

// Constant-time helpers (STRUCTURE.md section 12). value_barrier returns v, but the compiler may assume nothing
// about the result: wrapped around a mask or an accumulator it stops the optimiser from turning
// branch-free code into branches (or a loop into an early exit) on a secret.
#if defined(__GNUC__) || defined(__clang__)
static inline uint32_t value_barrier(uint32_t v)
{
  __asm__ __volatile__("" : "+r"(v));
  return v;
}
#else
static inline uint32_t value_barrier(uint32_t v)
{
  volatile uint32_t t = v;
  return t;
}
#endif

// True if the n bytes at a and at b are equal; the time does not depend on where they differ.
bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

// Size arithmetic that cannot wrap around: the result, or std::bad_alloc (reported as error 7) if it
// does not fit in a size_t. Used wherever a size is computed from the size of a file.
inline size_t checked_add(size_t a, size_t b)
{
  if (b > SIZE_MAX - a) throw std::bad_alloc();
  return a + b;
}
inline size_t checked_mul(size_t a, size_t b)
{
  if (b != 0 && a > SIZE_MAX / b) throw std::bad_alloc();
  return a * b;
}
