// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "common.h"

#include <cstring>
#include <initializer_list>

#include "platform.h"

std::string errarg;

namespace {

const FormatInfo FORMATS[] = {
  { FORMAT_NAME_100, "1.0.0", MAGIC_100, false, NL, SALT_LEN, 1, BLOCK_LEN, HDR_LEN, TAG_LEN },
  { FORMAT_NAME_120, "1.2.0", MAGIC_120, true, NL, SALT_LEN, 1, BLOCK_LEN, HDR_LEN, TAG_LEN },
  { FORMAT_NAME_130, "1.3.0", MAGIC_130, true, NL_130, SALT_LEN_130, STREAMS_130, BLOCK_LEN_130, HDR_LEN_130, TAG_LEN_130 },
  { FORMAT_NAME_140, "1.4.0", MAGIC_140, true, NL_130, SALT_LEN_130, STREAMS_130, BLOCK_LEN_130, HDR_LEN_140, TAG_LEN_130 },
};

}  // namespace

const FormatInfo &format_info(Format format)
{
  return FORMATS[format];
}

bool format_of_magic(const uint8_t *p, Format *format)
{
  for (Format f : { FORMAT_100, FORMAT_120, FORMAT_130, FORMAT_140 })
    if (memcmp(p, FORMATS[f].magic, 4) == 0) { *format = f; return true; }
  return false;
}

bool level_of_name(const std::string &v, unsigned *n)
{
  static const struct { const char *name; unsigned n; } levels[] = { { "medium", LEVEL_MEDIUM }, { "high", LEVEL_HIGH }, { "max", LEVEL_MAX } };
  std::string lower(v);
  for (char &c : lower) c = (char)(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
  for (const auto &l : levels)
    if (lower == l.name) { *n = l.n; return true; }
  return false;
}

void report_error(int numer)
{
  const std::string &a = errarg;
  std::string m;
  switch (numer) {
    case 1:  m = "ERROR#1: Can't read from: " + a + "\n"; break;
    case 2:  m = "ERROR#2: Can't write to: " + a + "\n"; break;
    case 3:  m = "ERROR#3: Wrong number of parameters.\nType groovychacha for help.\n"; break;
    case 4:  m = "ERROR#4: Invalid option: " + a + "\nType groovychacha for help.\n"; break;
    case 5:  m = "ERROR#5: Faulty keyfile: " + a + "\n"; break;
    case 6:  m = "ERROR#6: Inputfile and outputfile must differ.\nType groovychacha for help.\n"; break;
    case 7:  m = "ERROR#7: Not enough memory (phrase mode needs 2 GiB free).\n"; break;
    case 8:  m = "ERROR#8: Can't find begin of code in: " + a + "\n"; break;
    case 9:  m = "ERROR#9: Duplicate argument on commandline: " + a + "\nType groovychacha for help.\n"; break;
    case 10: m = "ERROR#10: Argument missing: " + a + "\nType groovychacha for help.\n"; break;
    case 11: m = "ERROR#11: Can't find end of code in: " + a + "\n"; break;
    case 12: m = "ERROR#12: CRC error in: " + a + "\n"; break;
    case 13: m = "ERROR#13: Authentication failed (wrong key, or data damaged or not in the " FORMAT_NAME_100 ", " FORMAT_NAME_120 ", " FORMAT_NAME_130 " or " FORMAT_NAME_140 " format).\n"; break;
    case 14: m = "ERROR#14: System random generator failed.\n"; break;
    case 15: m = "ERROR#15: Can't lock the 2 GiB in RAM (requirelock or GROOVYCHACHA_REQUIRE_LOCK=1 is set).\n"; break;
    default: return;
  }
  write_message(MSG_ERR, m);
}

[[noreturn]] void errorexit(int numer)
{
  report_error(numer);
  throw ExitError{numer};
}

namespace {

// Closes the file on every way out of readfile and writefile, errors included.
struct OpenFile {
  FileHandle f;
  explicit OpenFile(FileHandle h) : f(h) {}
  ~OpenFile() { if (f != NO_FILE) close_file(f); }
  OpenFile(const OpenFile &) = delete;
  OpenFile &operator=(const OpenFile &) = delete;
};

// Unbuffered, so no stdio copy of the data exists; a regular file is read straight into a
// buffer of its size, anything else grows by doubling (the buffer wipes the storage it leaves behind).
template <class Buffer>
Buffer read_whole(const std::string &name)
{
  errarg = name;
  uint64_t size = UNKNOWN_SIZE;
  OpenFile in(open_input(name, &size));
  if (in.f == NO_FILE) errorexit(1);
  Buffer data;
  if (size != UNKNOWN_SIZE) {
    if (size > PTRDIFF_MAX) throw std::bad_alloc();
    if (size > SIZE_MAX - 1) throw std::bad_alloc();
    data.resize((size_t)size + 1);  // +1: EOF read fits without growing
  }
  size_t n = 0;
  for (;;) {
    if (n == data.size()) {
      data.reserve(data.size() < 65536 ? 65536 : checked_mul(data.size(), 2));
      data.resize(data.capacity());
    }
    int64_t k = read_input(in.f, data.data() + n, data.size() - n);
    if (k < 0) errorexit(1);
    if (k == 0) break;
    n += (size_t)k;
  }
  data.resize(n);
  return data;
}

}  // namespace

Buf readfile(const std::string &name)
{
  return read_whole<Buf>(name);
}

SecretBuf readsecretfile(const std::string &name)
{
  return read_whole<SecretBuf>(name);
}

void writefile(const std::string &name, const Buf &data)
{
  errarg = name;
  // The data goes to a temporary file that replaces the target only when everything has been
  // written, so a failure leaves neither partial plaintext nor a truncated target. The handle is
  // closed before the file is renamed or removed: Windows refuses both while it is open, and on Linux
  // the file gets its temporary name when it is closed.
  std::string temp;
  FileHandle f = open_output(name, temp);
  if (f == NO_FILE) errorexit(2);
  bool ok = write_output(f, data.data(), data.size());
  if (!close_file(f)) ok = false;
  if (ok && !temp.empty()) ok = commit_output(temp, name);
  if (!ok) {
    remove_output(temp);
    errorexit(2);
  }
}

void randbytes(uint8_t *p, size_t n)
{
  if (!os_random(p, n)) errorexit(14);
}

bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
  uint32_t diff = 0;
  for (size_t i = 0; i < n; i++) diff = value_barrier(diff | (uint32_t)(a[i] ^ b[i]));
  return diff == 0;
}

void wipe(void *p, size_t n)
{
  secure_zero(p, n);
}
