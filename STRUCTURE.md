# GroovyChaCha 1.3.0: software structure and flow

This document describes how the program is built and how data moves through it. For the cryptographic reasoning see [ANALYSIS.md](ANALYSIS.md); for usage see [README.md](README.md); for diagrams of one block passing through the cipher see [VISUALIZATION.md](VISUALIZATION.md); for the tests, the local check list and what the tests cannot show see [TESTING.md](TESTING.md); for the threat model and how to report a problem see [SECURITY.md](SECURITY.md); for what each release contains see [CHANGELOG.md](CHANGELOG.md).

## 1. Overview

GroovyChaCha is a single-process command line tool written in C++11 for Linux, macOS and Windows on x86-64 and on arm64, with no third-party dependencies. Everything that needs the operating system is in one platform layer (sections 2 and 11). It reads one input file completely into memory, transforms it, and writes one output file. There is no daemon, network access, or persistent state.

The program writes file format GroovyChaCha 1.4.0, and reads it and the formats before it, GroovyChaCha 1.3.0, GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, each named after the release that introduced it. Formats 1.2.0 and 1.0.0 are one layer of ChaCha20 on a block of 256 bits, with a secret 256-bit tweak for every block that is the ChaCha20 key of that block, a random salt and nonce, HMAC-SHA-256 for the key derivation, the tweaks and the tag, and Argon2 for a phrase. They differ in the name in their labels and tag lines, in their magic, and in the message of a tweak, which in format 1.2.0 also holds the salt of the file (sections 5.1 and 5.3). The key K of a file of these formats is 256 bits: four lines of a key file, or 32 bytes of Argon2 output. Format 1.3.0 has blocks of 512 bits, each XORed with three whole ChaCha20 keystream blocks under three secret 256-bit keys of the block, a random salt of 32 bytes and three random nonces, one for each stream, HMAC-SHA-512 for the key derivation, the keys of the blocks and the tag, and Argon2 for a phrase. Its key K is 512 bits: eight lines of a key file, or 64 bytes of Argon2 output (sections 5.1 to 5.4). Format 1.4.0 is format 1.3.0 with three keys for every *segment* of 2^n blocks in the place of three for every block, with n a byte of its header and of the message of its tweak key: the program writes n = 8, 5 or 0, the *levels* `medium` (the default), `high` and `max`, and reads any n from 0 to 16. The program writes format 1.4.0 alone; the sealing of the other formats is in the tests, in [seal_frozen.cpp](test/seal_frozen.cpp) (section 10).

```
groovychacha act=e|d|em|dm in=FILE out=FILE key=KEYFILE | phrase [level=medium|high|max] [argon2i|argon2id] [requirelock]
```

| `act=` | Meaning | Steps |
|---|---|---|
| `e` | Encrypt, binary output | read, `seal`, write |
| `d` | Decrypt, binary input | read, `unseal`, write |
| `em` | Encrypt, e-mail text output | read, `seal`, `high2low`, write |
| `dm` | Decrypt, e-mail text input | read, `low2high`, `unseal`, write |

The code is split into small units, each with one job. Source files are in [src/](src/); the build is described in [CMakeLists.txt](CMakeLists.txt) and [CMakePresets.json](CMakePresets.json).

| Unit | Files | Responsibility |
|---|---|---|
| Entry point | [main.cpp](src/main.cpp) | Argument parsing, the choice of the level and of the phrase KDF, orchestration, `bad_alloc` handling |
| Platform | [platform.h](src/platform.h), [platform_posix.cpp](src/platform_posix.cpp) (Linux, macOS), [platform_win32.cpp](src/platform_win32.cpp) (Windows) | Everything that needs the operating system and nothing else does: file calls, the system random generator, the same-file test, available memory, whether an x86-64 CPU has AVX2 (`cpu_has_avx2`), the environment variables (`level_requested`, `argon2i_requested`, `argon2id_requested`, `lock_required`), process hardening, memory and stack locking, the back end of the wiping allocators, the secret mapping of the Argon2 table, messages, the phrase prompt without echo. No other file of the program includes an OS header |
| Common | [common.h](src/common.h), [common.cpp](src/common.cpp) | `Buf` and `SecretBuf` with their wiping allocators, the formats (`Format`, `format_info`, `format_of_magic`), the levels (`LEVEL_MEDIUM`, `LEVEL_HIGH`, `LEVEL_MAX`, `DEFAULT_LEVEL`, `level_of_name`), the lengths of the container, the KDF parameter sets (`ARGON2I_KDF`, `ARGON2ID_KDF`, `DEFAULT_KDF`, `KEYFILE_KDF`), error messages and `ExitError`, `readfile`, `readsecretfile` and `writefile`, `randbytes`, `wipe`, `ct_equal`, `value_barrier`, size arithmetic that cannot wrap around |
| Versions | [version.h](src/version.h) | Program version (`PACKAGE_VERSION`); name and magic of each file format (`FORMAT_NAME_100` and `MAGIC_100`, `FORMAT_NAME_120` and `MAGIC_120`, `FORMAT_NAME_130` and `MAGIC_130`, `FORMAT_NAME_140` and `MAGIC_140`) |
| Keys | [keys.h](src/keys.h), [keys.cpp](src/keys.cpp) | Key file parser (four or eight keys), phrase prompt, KDF parameter checks (`kdf_ok`, `kdf_written`), key derivation (`derive_keys` for formats 1.2.0 and 1.0.0, `derive_keys_130` for format 1.3.0, `derive_keys_140` for format 1.4.0) with the check that a key file fits the format, the branch-free hexadecimal digit (`hex_digit`) |
| Container | [container.h](src/container.h), [container.cpp](src/container.cpp) | `seal` and `unseal`: the container of format 1.4.0, which `seal` writes, and of every format that `unseal` reads, the tag, the order of operations |
| Cipher | [groovychacha_cipher.h](src/groovychacha_cipher.h), [groovychacha_cipher.cpp](src/groovychacha_cipher.cpp) | `GroovyChaChaCipher`, for formats 1.2.0 and 1.0.0: the tweak of every block and the encryption of the blocks with ChaCha20; `GroovyChaChaCipher512`, for formats 1.3.0 and 1.4.0 (`GroovyChaChaCipher130` and `GroovyChaChaCipher140`): the three keys of every segment, a block in format 1.3.0, and the encryption of the blocks with three ChaCha20 streams; the padding (`unpad32`, `pad64`, `unpad64`) |
| ChaCha20 | [chacha20.h](src/chacha20.h), [chacha20.cpp](src/chacha20.cpp); [chacha20_simd.h](src/chacha20_simd.h), [chacha20_x86.cpp](src/chacha20_x86.cpp), [chacha20_arm.cpp](src/chacha20_arm.cpp) | The ChaCha20 block function (RFC 8439) on many blocks at once, each with a key and a counter of its own (`chacha20_blocks`). Two implementations that give the same bytes: portable code, one block at a time; and vector code, AVX2 on x86-64 (8 blocks at once) and NEON on arm64 (4 blocks at once), used where the build has it and the CPU can run it (`chacha20_vector_available`) |
| Hashes | [sha256.h](src/sha256.h), [sha512.h](src/sha512.h), [blake2b.h](src/blake2b.h) (+ `.cpp`) | SHA-256 with HMAC-SHA-256; SHA-512 with HMAC-SHA-512, a copy of those of SillyDES (section 10); BLAKE2b (RFC 7693) with Argon2's variable-length hash $H'$ |
| KDF | [kdf.h](src/kdf.h), [kdf.cpp](src/kdf.cpp) | Argon2i and Argon2id (RFC 9106) and the memory check that precedes them |
| Armor | [armor.h](src/armor.h), [armor.cpp](src/armor.cpp), [crc32.h](src/crc32.h), [crc32.cpp](src/crc32.cpp) | Binary to text conversion for e-mail, with CRC-32, between the tag lines of each format |
| Text | [text.h](src/text.h), [text.cpp](src/text.cpp), [unicode_tables.h](src/unicode_tables.h) | The canonical form of a phrase (UTF-8 check, Unicode normalisation, removal of invisible characters, at most 1000 characters), computed in constant time; decoding of a key file or e-mail text that comes from another system. The tables are generated by [tools/gen_unicode.cpp](tools/gen_unicode.cpp) |
| Tests | [test_primitives.cpp](test/test_primitives.cpp), [test_e2e.cpp](test/test_e2e.cpp), [unicode_conformance.cpp](test/unicode_conformance.cpp), [text_reference.cpp](test/text_reference.cpp), [residue_core.cpp](test/residue_core.cpp), [ct_valgrind.cpp](test/ct_valgrind.cpp), [ct_timing.cpp](test/ct_timing.cpp), [ct_branches.sh](tools/ct_branches.sh), [seal_frozen.cpp](test/seal_frozen.cpp) | Unit tests of the primitives and of every format, the sealing of formats 1.3.0, 1.2.0 and 1.0.0 that the tests use, end-to-end tests of the binary, the Unicode conformance check, the plain normaliser that the one of the program is compared with, the memory residue scan, and the constant-time checks (Valgrind with secrets marked uninitialised, a statistical timing test, a branch report of the disassembly) |

Every cryptographic algorithm is implemented here from its standard; no cryptographic library is linked. The same holds for the Unicode normalisation of a phrase. The normative document for each one, and what it is checked against (by `test_primitives` unless stated otherwise):

| Algorithm | Standard | Implementation | Tested against |
|---|---|---|---|
| ChaCha20 | RFC 8439 | [chacha20.cpp](src/chacha20.cpp) (portable); [chacha20_x86.cpp](src/chacha20_x86.cpp) (AVX2) and [chacha20_arm.cpp](src/chacha20_arm.cpp) (NEON) | RFC 8439: the quarter round of section 2.1.1, the block function of section 2.3.2 and the five vectors of appendix A.1, the encryption of section 2.4.2 and the three vectors of appendix A.2, on the portable code and on the vector code; the portable code against the vector code on random keys, nonces and counters |
| SHA-256 | FIPS 180-4 | [sha256.cpp](src/sha256.cpp) | The FIPS 180-4 examples (empty message, `"abc"`, the two-block message, one million `a`) |
| HMAC-SHA-256 | RFC 2104 (FIPS 198-1) | [sha256.cpp](src/sha256.cpp) | RFC 4231 test cases 2 and 6 |
| SHA-512 | FIPS 180-4 | [sha512.cpp](src/sha512.cpp) | The FIPS 180-4 examples (empty message, `"abc"`, the two-block message of SHA-512, one million `a`) |
| HMAC-SHA-512 | RFC 2104 (FIPS 198-1) | [sha512.cpp](src/sha512.cpp) | RFC 4231 test cases 2 and 6 |
| BLAKE2b | RFC 7693 | [blake2b.cpp](src/blake2b.cpp) | RFC 7693 vectors |
| Argon2i, Argon2id, $H'$ | RFC 9106 (version 0x13) | [kdf.cpp](src/kdf.cpp), [blake2b.cpp](src/blake2b.cpp) | RFC 9106 vectors and the reference implementation's vectors |
| CRC-32 | IEEE 802.3, as in zlib | [crc32.cpp](src/crc32.cpp) | Standard check value of `"123456789"` |
| Normalisation (NFKC) | Unicode Standard Annex #15, Unicode 18.0.0 | [text.cpp](src/text.cpp); tables generated from the Unicode Character Database into [unicode_tables.h](src/unicode_tables.h) | The complete `NormalizationTest.txt` of that version (target `check_unicode`); a fixed subset in `test_primitives`; in both, the plain normaliser of the tests ([text_reference.cpp](test/text_reference.cpp)) |
| The formats themselves | this document, sections 5 and 6 | [keys.cpp](src/keys.cpp), [groovychacha_cipher.cpp](src/groovychacha_cipher.cpp), [container.cpp](src/container.cpp) | Known answers of each format: the keys, the tweaks of blocks 0 and 259 (in format 1.3.0 the keys of blocks 0, 1 and 259, in format 1.4.0 the tweak key at n of 0, 1, 5, 8 and 16 and the keys of segments 0, 1 and 259), ten blocks, and six blocks across the wrap of the counter (in format 1.4.0 also runs of blocks across the end of a segment at n of 1, 5 and 8), computed by an independent implementation (Python's `hmac` and `hashlib` with the ChaCha20 of its `cryptography` library); in formats 1.3.0 and 1.4.0 also the keys of a phrase through Argon2i and through Argon2id, with OpenSSL's Argon2 (`openssl kdf`), and containers of that implementation, which the program opens (in format 1.4.0 at n of 8, 1 and 16) |

## 2. Layers and module dependencies

The program is layered. Higher layers call lower ones; nothing calls upward. `common` is used by almost everything and is omitted from some arrows below for readability.

In words: `main` drives everything. It asks `keys` for key input, `container` for sealing or unsealing, `armor` for text conversion, `common` for file I/O and the platform layer for the environment variables. `container` combines `keys` (key derivation) with `groovychacha_cipher` and `sha256` or `sha512` (the tag). `groovychacha_cipher` uses `sha256` (HMAC) for the tweaks of formats 1.2.0 and 1.0.0, `sha512` for the keys of the segments of format 1.4.0 and of the blocks of format 1.3.0, and `chacha20` for the keystream. `chacha20` calls the vector code (`chacha20_x86.cpp` with AVX2 or `chacha20_arm.cpp` with NEON, declared in `chacha20_simd.h`) where the build has it, and asks the platform layer (`cpu_has_avx2`) whether an x86-64 CPU has AVX2. `keys` uses `sha256` and `sha512` (HMAC) to derive the keys and `kdf` (Argon2i and Argon2id) for phrases, and `kdf` uses `blake2b`. `keys` and `armor` use `text` for what comes from outside as text: the phrase, the key file and the e-mail message. The platform layer is below everything else: `common`, `keys`, `kdf`, `chacha20` and `main` call it, and it calls nothing of the program but `wipe`.

```mermaid
flowchart TD
    main["main.cpp<br/>CLI and orchestration"]
    armor["armor<br/>high2low / low2high"]
    crc["crc32<br/>Crc32"]
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys, derive_keys_130, derive_keys_140,<br/>kdf_ok, kdf_written"]
    cipher["groovychacha_cipher<br/>GroovyChaChaCipher, GroovyChaChaCipher512<br/>(130, 140), unpad32, pad64, unpad64"]
    chacha20["chacha20<br/>chacha20_blocks"]
    chacha20simd["chacha20_x86, chacha20_arm<br/>AVX2 and NEON"]
    kdf["kdf<br/>argon2 (i, id)"]
    blake2b["blake2b<br/>Blake2b, blake2b_long"]
    sha256["sha256<br/>Sha256, Hmac256"]
    sha512["sha512<br/>Sha512, Hmac512"]
    text["text<br/>canonical_phrase, decode_text"]
    common["common<br/>Buf, SecretBuf, file I/O,<br/>randbytes, errorexit, ct_equal"]
    platform["platform<br/>files, random numbers, memory, hardening,<br/>cpu_has_avx2, environment variables"]

    main --> armor
    main --> container
    main --> keys
    main --> common
    main --> platform
    armor --> crc
    armor --> text
    keys --> text
    container --> keys
    container --> cipher
    container --> sha256
    container --> sha512
    keys --> kdf
    keys --> sha256
    keys --> sha512
    cipher --> chacha20
    cipher --> sha256
    cipher --> sha512
    chacha20 --> chacha20simd
    chacha20 --> platform
    kdf --> blake2b
    kdf --> platform
    container --> common
    cipher --> common
    keys --> common
    keys --> platform
    text --> common
    common --> platform
```

## 3. Class and data model

Most units are free functions; the stateful parts are small classes and structs.

In words: `GroovyChaChaCipher` is the cipher of formats 1.2.0 and 1.0.0. At construction it keys an `Hmac256` object with the tweak key, keeps the nonce of the file, and builds the head of the message of a tweak from the format: its name and ` block`, and in format 1.2.0 the salt of the file. The HMAC object is keyed once, and its pad states are reused for the tweak of every block (`tweak`), one HMAC output for one tweak. `crypt` computes the tweaks eight at a time and hands them to `chacha20_blocks`, so the vector code gets full batches. `GroovyChaChaCipher512` is the cipher of formats 1.3.0 and 1.4.0, and `GroovyChaChaCipher130` and `GroovyChaChaCipher140` make it for each: format 1.3.0 with n = 0, so that a segment is a block, and format 1.4.0 with the n of the file. At construction it keys an `Hmac512` object with the tweak key of 64 bytes, keeps the three nonces and n, and builds the heads of the two messages of the keys of a segment: `GroovyChaCha 1.4.0 segment AB` and `GroovyChaCha 1.4.0 segment C`, or `GroovyChaCha 1.3.0 block AB` and `GroovyChaCha 1.3.0 block C`, each followed by the salt of 32 bytes. `keys_ab(s)` gives keys A and B of segment *s*, the two halves of one output, and `keys_c(k)` the output whose halves are key C of segments 2*k* and 2*k* + 1. `crypt` takes up to eight blocks at a time, computes the keys of a segment when a block of a new segment comes, and calls `chacha20_blocks` three times, once for each stream with its nonce (section 5.3). ChaCha20 keeps nothing between calls: `chacha20_blocks` is a free function, and every block brings its own key. `KeyInput` carries what the user supplied: a phrase, or the four or eight keys of a key file, with their number (`nkeys`) and the name of the file for the message of error 5. `KeyMaterial` is what is left after derivation: the tweak key, the MAC key and the mask of the length byte; `KeyMaterial130` is the same for formats 1.3.0 and 1.4.0, with a tweak key and a MAC key of 64 bytes. `KdfParams` are the Argon2 parameters and the variant (Argon2id or Argon2i), stored in the file header. `PhraseScan` is what the constant-time pass over a phrase found (section 7.1). `Format` names a format, and `FormatInfo` is its row in the table `FORMATS` of [common.cpp](src/common.cpp): the name, the version that messages give, the magic, whether the salt is in the message of a tweak or of a key of a block or segment, the number of keys of a key file, and the lengths of the salt, the block, the header and the tag and the number of nonces.

```mermaid
classDiagram
    class GroovyChaChaCipher {
        -Hmac256 tweakmac_
        -uint8 nonce_[12]
        -uint8 head_[40]
        -size_t head_len_
        +GroovyChaChaCipher(tweakkey, nonce, format, salt)
        +tweak(i, out) void
        +crypt(p, n, first) void
    }
    class GroovyChaChaCipher512 {
        -Hmac512 tweakmac_
        -uint8 nonce_[3][12]
        -uint8 head_ab_[61]
        -uint8 head_c_[60]
        -size_t head_ab_len_
        -size_t head_c_len_
        -unsigned n_
        +keys_ab(s, out) void
        +keys_c(k, out) void
        +crypt(p, n, first) void
    }
    class GroovyChaChaCipher130 {
        +GroovyChaChaCipher130(tweakkey, nonces, salt)
    }
    class GroovyChaChaCipher140 {
        +GroovyChaChaCipher140(tweakkey, nonces, salt, n)
    }
    class Sha512 {
        +uint64 h[8]
        +uint8 buf[128]
        +uint64 total
        +update(p, n) void
        +final(out) void
    }
    class Hmac512 {
        +Sha512 inner
        +Sha512 outer
        +Hmac512(key, klen)
        +mac(msg, n, out) void
    }
    class Sha256 {
        +uint32 h[8]
        +uint8 buf[64]
        +uint64 total
        +update(p, n) void
        +final(out) void
    }
    class Hmac256 {
        +Sha256 inner
        +Sha256 outer
        +Hmac256(key, klen)
        +mac(msg, n, out) void
    }
    class Blake2b {
        +uint64 h[8]
        +uint8 buf[128]
        +size_t outlen
        +update(p, n) void
        +final(out) void
    }
    class Crc32 {
        -uint32 reg_
        +update(b) void
        +value() uint32
    }
    class KeyInput {
        +bool usephrase
        +bool require_lock
        +bool any_kdf
        +SecretBuf phrase
        +uint8 key[8][8]
        +int nkeys
        +string keyfile
    }
    class KeyMaterial {
        +uint8 tweakkey[32]
        +uint8 mackey[32]
        +uint8 lenmask
    }
    class KeyMaterial130 {
        +uint8 tweakkey[64]
        +uint8 mackey[64]
        +uint8 lenmask
    }
    class KdfParams {
        +uint32 logm
        +uint32 t
        +uint32 p
        +uint32 variant
    }
    class FormatInfo {
        +const char* name
        +const char* version
        +const char* magic
        +bool salt_in_tweak
        +int keys
        +size_t salt_len
        +size_t nonces
        +size_t block_len
        +size_t hdr_len
        +size_t tag_len
    }

    GroovyChaChaCipher *-- Hmac256
    Hmac256 *-- "2" Sha256
    GroovyChaChaCipher512 <|-- GroovyChaChaCipher130
    GroovyChaChaCipher512 <|-- GroovyChaChaCipher140
    GroovyChaChaCipher512 *-- Hmac512
    Hmac512 *-- "2" Sha512
    KeyInput ..> KeyMaterial : derive_keys
    KdfParams ..> KeyMaterial : derive_keys
    KeyInput ..> KeyMaterial130 : derive_keys_130, derive_keys_140
    KdfParams ..> KeyMaterial130 : derive_keys_130, derive_keys_140
    KeyMaterial ..> GroovyChaChaCipher : tweakkey
    KeyMaterial130 ..> GroovyChaChaCipher512 : tweakkey
    FormatInfo ..> GroovyChaChaCipher : name, salt_in_tweak
    FormatInfo ..> KeyMaterial : name in the labels
```

The constants of the formats are in [common.h](src/common.h) and [version.h](src/version.h):

| Constant | Value | Meaning |
|---|---|---|
| `FORMAT_NAME_140`, `FORMAT_NAME_130`, `FORMAT_NAME_120`, `FORMAT_NAME_100` | `"GroovyChaCha 1.4.0"`, `"GroovyChaCha 1.3.0"`, `"GroovyChaCha 1.2.0"`, `"GroovyChaCha 1.0.0"` | hashed into every key through the labels, written in the e-mail tag lines, named in the message of error 13 |
| `MAGIC_140`, `MAGIC_130`, `MAGIC_120`, `MAGIC_100` | `G C 01 40`, `G C 01 30`, `G C 01 20`, `G C 01 00` | the first four bytes of a container |
| `LEVEL_MEDIUM`, `LEVEL_HIGH`, `LEVEL_MAX` | 8, 5, 0 | the n that the levels write in format 1.4.0: segments of 256, 32 and 1 blocks |
| `DEFAULT_LEVEL` | `LEVEL_MEDIUM` | what encryption writes when neither `level=` nor `GROOVYCHACHA_LEVEL` asks |
| `N_MAX_140` | 16 | the largest n of a file of format 1.4.0 that `unseal` opens |
| `KEY_LEN` (`NL` = 4 keys of 8 bytes) | 32 | the key K of formats 1.2.0 and 1.0.0 |
| `KEY_LEN_130` (`NL_130` = 8 keys of 8 bytes) | 64 | the key K of formats 1.3.0 and 1.4.0 |
| `SALT_LEN`, `BLOCK_LEN`, `NONCE_LEN` | 16, 32, 12 | salt and block of formats 1.2.0 and 1.0.0; the nonce of every stream of every format |
| `SALT_LEN_130`, `BLOCK_LEN_130`, `STREAMS_130` | 32, 64, 3 | salt, block and streams of formats 1.3.0 and 1.4.0, with a nonce for each stream |
| `HDR_LEN` | 36 | magic, the four KDF bytes, salt, nonce |
| `HDR_LEN_130` | 76 | magic, the four KDF bytes, salt, three nonces |
| `HDR_LEN_140` | 77 | magic, the four KDF bytes, n, salt, three nonces |
| `TAG_LEN` | 32 | HMAC-SHA-256 tag |
| `TAG_LEN_130` | 64 | HMAC-SHA-512 tag of formats 1.3.0 and 1.4.0 |
| `PHRASE_MIN`, `PHRASE_MAX`, `PHRASE_LINE_MAX` | 20, 1000, 16000 | code points of a phrase, bytes of the line it comes from |
| `ARGON2I_KDF` = `DEFAULT_KDF` | `logm` 21, `t` 6, `p` 4, variant 1 | what a phrase goes through when nothing asks |
| `ARGON2ID_KDF` = `KEYFILE_KDF` | `logm` 21, `t` 1, `p` 4, variant 0 | the word `argon2id`; and the four KDF bytes of a container made with a key file |
| `MAX_KDF_BYTES` | 2^31 | the largest Argon2 table, 2 GiB |

Free functions by unit:

| Unit | Functions |
|---|---|
| common | `Buf` and `SecretBuf` with `SecureAllocator` and `LockedAllocator`, `format_info`, `format_of_magic`, `level_of_name`, `readfile`, `readsecretfile`, `writefile`, `randbytes`, `wipe`, `ct_equal`, `value_barrier`, `checked_add`, `checked_mul`, `report_error`, `errorexit` and `ExitError`; global `errarg` names the file or argument the next error message refers to |
| platform (`platform_posix.cpp`, `platform_win32.cpp`) | `secure_zero`, `os_random`, `open_input`, `read_input`, `open_output`, `commit_output`, `remove_output`, `write_output`, `close_file`, `same_file`, `readable_by_others`, `available_memory`, `cpu_has_avx2`, `harden_process`, `exit_process`, `lock_memory`, `secret_map`, `lock_stack`, `scrub_stack`, `secure_alloc`, `locked_alloc` (and their `free`), `write_message`, `utf8_args` (Windows), `stdin_is_terminal`, `read_secret_line`, and one function for each environment variable: `level_requested`, `lock_required`, `argon2i_requested`, `argon2id_requested`. The scan build adds the hook `residue_scan_at_exit` (section 9) |
| keys | `readkeyfile`, `getphrase(confirm)`, `kdf_ok`, `kdf_written`, `derive_keys`, `derive_keys_130`, `derive_keys_140`, `hex_digit` |
| container | `seal`, `unseal` (with `keys_512`, `crypt_512` and `open_512` inside, for formats 1.3.0 and 1.4.0) |
| groovychacha_cipher | `unpad32`, `pad64`, `unpad64` |
| seal_frozen (tests only, [seal_frozen.cpp](test/seal_frozen.cpp)) | `seal_frozen` (formats 1.0.0, 1.2.0 and 1.3.0, with `seal_130` inside), `seal_format` (any format, through `seal` or `seal_frozen`), `pad32` |
| chacha20 | `chacha20_blocks`, `chacha20_vector_available`, `chacha20_quarter_round` (`chacha20.h`); `chacha20_avx2` and `chacha20_neon` (`chacha20_simd.h`, in `chacha20_x86.cpp` and `chacha20_arm.cpp`) |
| kdf | `argon2` (`argon2id` is the same with the variant fixed) |
| blake2b | `blake2b_long` |
| armor | `high2low`, `low2high` |
| text | `decode_text`, `canonical_phrase`; for the tests `phrase_scan`, `normalize`, `ct_sort` |

## 4. Program flow

### 4.1 Top level

`main` (`wmain` on Windows, which first turns the UTF-16 arguments into UTF-8 with `utf8_args`) first calls `harden_process`, which switches on the data-independent timing mode of the CPU on arm64 where it has one, sets the core-file limit to zero and clears the dumpable flag (on Windows: an access list on the process, mitigation policies and no crash dialog; section 12), so a crash leaves no core file and other processes of the same user cannot attach a debugger or read the process memory, and then `lock_stack`, which locks a window of stack in RAM. When everything has returned it calls `scrub_stack`, which wipes the same window, so that temporaries and spilled registers the compiler left behind are gone too, and then `exit_process`, which ends the process with `_exit` (`TerminateProcess` on Windows): the vector registers can still hold plaintext (glibc copies through them), and exit-time code, such as the dynamic linker resolving a lazily bound symbol, would save them on the stack after the wipe. In between, `run` does everything else inside one `try` block (section 8); it is `noinline`, so that its frame lies below the frame of `main` and inside the window that `scrub_stack` wipes.

`run` prints the usage text and returns 3 when there are no arguments. Otherwise `parse_args` takes the four arguments that every run needs (`act=`, `in=`, `out=`, and `key=` or `phrase`) and at most one word of each of the three optional kinds (the level, `level=medium`, `level=high` or `level=max`, in any case; the phrase KDF, `argon2i` or `argon2id`; `requirelock`), in any order, so four to seven in all. Fewer than four or more than seven is error 3, an unknown option (`format=` among them), an invalid value of `act=` or a value of `level=` that names no level (`level_of_name`) error 4, a duplicate error 9 and a missing argument error 10. `argon2i` together with `argon2id` is error 9, and so is `phrase` together with `key=`, where the key file would not be used; `argon2i` or `argon2id` when encrypting with a key file is error 10. All of this is decided before a phrase is asked. `run` then decides which level and which KDF an encryption writes (below), asks for the phrase, rejects an output that is the same file as the input or as the key file (`same_file`: by name, and by device and inode, so links and other spellings count too), reads the key file (four keys or eight), warns on stderr when its mode lets other users read it (`readable_by_others`; the run goes on and the exit code is unchanged), reads the input and runs the selected pipeline. Output is written last and only if everything before it succeeded.

```mermaid
flowchart TD
    start(["start"]) --> noargs{"no arguments?"}
    noargs -- yes --> usage["print usage, exit 3"]
    noargs -- no --> parse["parse_args<br/>exit 3, 4, 9 or 10 on error"]
    parse --> choose["level and KDF to write<br/>exit 4 if GROOVYCHACHA_LEVEL names no level"]
    choose --> usephrase{"phrase option?"}
    usephrase -- yes --> getphrase["getphrase(confirm = encrypting)<br/>exit 10 if refused on a pipe"]
    usephrase -- no --> same
    getphrase --> same{"out is the same file<br/>as in or as the key file?"}
    same -- yes --> e6["exit 6"]
    same -- no --> haskey{"key= given?"}
    haskey -- yes --> readkey["readkeyfile, exit 1 or 5<br/>warning if others can read it"]
    haskey -- no --> read
    readkey --> read["readfile(in), exit 1 on error"]
    read --> enc{"encrypting?"}
    enc -- yes --> seal["seal<br/>exit 5, 7, 14 or 15"]
    seal --> emE{"e-mail style?"}
    emE -- yes --> h2l["high2low"]
    emE -- no --> write
    h2l --> write
    enc -- no --> emD{"e-mail style?"}
    emD -- yes --> l2h["low2high<br/>exit 8, 11 or 12 on error"]
    emD -- no --> unseal
    l2h --> unseal["unseal<br/>exit 13 on any failure of the file,<br/>5 if the key file does not fit its format"]
    unseal --> write["writefile(out), exit 2 on error"]
    write --> done(["exit 0"])
```

What an encryption writes is decided in `run` before anything is asked or read. The first line that applies counts: a word goes before a variable, and a variable counts only when its value is exactly `1`, but for `GROOVYCHACHA_LEVEL`, which counts when it is set and not empty. The format is always 1.4.0.

| | In this order |
|---|---|
| Level | the word `level=medium`, `level=high` or `level=max`; `GROOVYCHACHA_LEVEL` (`level_requested` of the platform layer, which gives an empty string when the variable is unset or empty and `?` for a value that is not printable ASCII or longer than 15 characters): its value must name a level, in any case (`level_of_name`), or it is error 4 with the name of the variable; otherwise `DEFAULT_LEVEL`, which is `medium`. The level gives n: 8, 5 or 0 |
| Phrase KDF | the word `argon2i`: `ARGON2I_KDF`; the word `argon2id`: `ARGON2ID_KDF`; `GROOVYCHACHA_ARGON2I=1` (`argon2i_requested` of the platform layer): `ARGON2I_KDF`; `GROOVYCHACHA_ARGON2ID=1` (`argon2id_requested`): `ARGON2ID_KDF`; otherwise `DEFAULT_KDF`, which is Argon2i |
| Key file | no KDF runs: the variables are ignored, a word is error 10, and the four KDF bytes of the container are `KEYFILE_KDF`; the key file must fit the format, eight keys, or `seal` stops with error 5 (section 6.3) |
| Locking | `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` (`lock_required`) sets `KeyInput::require_lock`, for encryption and decryption alike |

Decryption follows the file and needs no level or KDF word; one that is given is checked for duplicates, contradictions and its value like any other and then ignored, and so are the variables. The format comes from the magic of a container, and for an e-mail text from its tag lines, which must name the format of the container between them; in format 1.4.0 n comes from header byte 8. The KDF variant and its parameters come from header bytes 4 to 7, which must be one of the two sets that encryption writes (section 6.1). A key file must fit the format of the file, or `unseal` stops with error 5 before any key is used.

Out-of-memory (`std::bad_alloc`) anywhere between reading and writing is caught in `main` and reported as error 7. In phrase mode `argon2` checks beforehand, with `available_memory()` of the platform layer, that the machine has the memory that the KDF parameters ask for (2 GiB, and 64 MiB for the rest of the process) and exits with error 7 itself, because Linux would otherwise grant the allocation and kill the process later (on Windows the commit of the table fails instead, which is error 7 as well).

### 4.2 Encryption sequence

In words: `seal` is given n, from the level, and the KDF parameters, and writes format 1.4.0, the only format that the program writes. It refuses an n above 16 with error 13, draws a random 32-byte salt and three random 12-byte nonces, derives the key material with `derive_keys_140` (for a phrase through Argon2, for a key file directly from its 64 bytes; then HMAC-SHA-512 with the labels of the format, and the tweak key from n and the three nonces as well, so they are drawn first; section 5.1), pads the plaintext to a multiple of 64 bytes with `pad64`, encrypts every block with three ChaCha20 streams under the keys of its segment (`GroovyChaChaCipher140`), puts the 77-byte header in front and appends a 64-byte HMAC-SHA-512 tag over everything before it (encrypt-then-MAC). The buffer is reserved once for the whole container, so the plaintext is never copied. `derive_keys_140` first checks that a key file fits the format, and stops with error 5 if it does not (section 6.3). The tests make the containers of formats 1.3.0, 1.2.0 and 1.0.0 with `seal_frozen` ([seal_frozen.cpp](test/seal_frozen.cpp)), which does the same with the sizes, the keys and the cipher of each of them: `derive_keys`, `pad32` and `GroovyChaChaCipher` with a 16-byte salt, one nonce and HMAC-SHA-256 in formats 1.2.0 and 1.0.0, and `derive_keys_130`, `pad64` and `GroovyChaChaCipher130` with the 76-byte header of format 1.3.0.

The salt and the nonces are drawn inside `seal` (and for the tests `seal_frozen`) and nowhere else; no interface lets a caller supply them, and `seal` exits with error 14 if the random source fails or returns an all-zero salt or nonce, or two equal nonces. This is an invariant of the design, not a convenience: every segment, and in the formats that the program reads every block, is encrypted with ChaCha20 keys of its own, and the fresh salt and nonces are what separate the keys of one file from those of every other file (see [ANALYSIS.md](ANALYSIS.md), the section on the salt and the keys of a file).

```mermaid
sequenceDiagram
    participant M as main
    participant C as container (seal)
    participant R as common (randbytes)
    participant K as keys (derive_keys_140)
    participant O as GroovyChaChaCipher140
    participant H as Hmac512

    M->>C: seal(data, keys, n, kdf)
    Note over C: exit 13 if n is above 16
    C->>R: randbytes(salt, 32)
    C->>R: randbytes(nonces, 36)
    Note over C: exit 14 if the salt or a nonce is all zero, or two nonces are equal
    C->>K: derive_keys_140(keys, salt, n, nonces, kdf)
    K-->>C: KeyMaterial130 (tweakkey, mackey, lenmask)
    C->>C: reserve room for header, padding and tag
    C->>C: pad64(data, lenmask), in place
    C->>O: construct(tweakkey, nonces, salt, n), then crypt(data), in place
    Note over O: one keyed HMAC state
    loop each batch of up to eight blocks
        O->>O: keys_ab(s) and keys_c(s >> 1) for each new segment s = j >> n
        O->>O: chacha20_blocks three times: a keystream block per block and stream, counter j mod 2^32
        O->>O: XOR the three keystream blocks into each block
    end
    C->>C: insert header (magic G C 01 40, kdf params, n, salt, three nonces) in front
    C->>H: mac(header and ciphertext) with mackey
    H-->>C: 64-byte tag
    C->>C: append tag
    C-->>M: data holds the container
```

### 4.3 Decryption sequence

In words: `unseal` first takes the format from the magic (`format_of_magic`), and for an e-mail text checks that it is the format of the tag lines, then the size against the header, one block and the tag, the KDF parameters against the two sets that encryption writes, and in format 1.4.0 that n is at most 16, because those bytes are not yet authenticated. It derives the keys, recomputes the HMAC over the whole file except the tag and compares it in constant time. Only if the tag matches does it decrypt. Every failure gives the same error 13, so the program says nothing about which check failed; a key file that does not fit the format of the file is error 5, from the key derivation, before any key is used. In formats 1.3.0 and 1.4.0 `unseal` hands over to `open_512` after these checks: it reads the salt and the three nonces, derives the keys with `derive_keys_130` or `derive_keys_140` (`keys_512`), checks the 64-byte HMAC-SHA-512 tag in constant time, decrypts with `GroovyChaChaCipher130` or `GroovyChaChaCipher140` (`crypt_512`) and removes the padding with `unpad64`. The diagram shows format 1.4.0; formats 1.2.0 and 1.0.0 take the same steps with `derive_keys`, HMAC-SHA-256, `GroovyChaChaCipher` and `unpad32`.

```mermaid
sequenceDiagram
    participant M as main
    participant U as container (unseal, open_512)
    participant K as keys (derive_keys_140)
    participant H as Hmac512
    participant O as GroovyChaChaCipher140

    M->>U: unseal(data, keys, tagged)
    U->>U: magic must be G C 01 40, G C 01 30, G C 01 20 or G C 01 00, of the format of the tag lines if any
    U->>U: check size (header, at least one block, a multiple of the block, tag)
    U->>U: kdf_written(params from header), n at most 16
    alt any check fails
        U-->>M: exit 13
    end
    U->>K: derive_keys_140(keys, salt, n, nonces, kdf)
    K-->>U: KeyMaterial130
    U->>H: mac(data without tag) with mackey
    H-->>U: expected tag
    U->>U: ct_equal with the stored tag
    alt tag differs
        U-->>M: exit 13
    end
    U->>O: construct(tweakkey, nonces, salt, n), then crypt(ciphertext part of data), in place
    U->>U: slide plaintext over the header, wipe stale tail and tag
    U->>U: unpad64(data, lenmask), wiping the padding
    U-->>M: data holds the plaintext
```

## 5. The cipher in detail

Each format has four parts: the keys of one container, one block through ChaCha20, the blocks of a file with their keys and counters, and the padding. In formats 1.2.0 and 1.0.0 they are the same but for the names in the labels and the message of a tweak; format 1.3.0 has each of them in a form of its own, given after theirs in each section, and format 1.4.0 is format 1.3.0 with the keys of a segment of 2^n blocks in the place of those of a block, given after format 1.3.0.

### 5.1 Key derivation

`derive_keys` in [keys.cpp](src/keys.cpp). K is the 32 bytes of the key file, or 32 bytes of Argon2 output for a phrase; from K on the two cases are the same. Every key is HMAC-SHA-256 under K of a label of its own and the salt, so the keys are outputs of one PRF at different inputs, and every key depends on every bit of K and on the salt:

```mermaid
flowchart TD
    in{"KeyInput"} -- phrase --> sc["argon2(variant, phrase, salt, 2^logm KiB, t, p)<br/>output 32 bytes"]
    in -- key file --> kf["4 keys, 32 bytes, from the file"]
    sc --> K["K, 32 bytes"]
    kf --> K
    K --> tk["tweakkey = HMAC(K, 'GroovyChaCha N tweak' + salt), 32 bytes"]
    K --> ck["mackey = HMAC(K, 'GroovyChaCha N mac' + salt), 32 bytes"]
    K --> lm["lenmask = first byte of HMAC(K, 'GroovyChaCha N pad' + salt)"]
```

N is the format, 1.2.0 or 1.0.0. The label is the format name, a space and a word, without a terminating zero, followed by the 16 bytes of the salt; `derive_keys` builds it from `format_info(format).name`, and every format name has 18 characters. One `Hmac256` keyed with K computes the three outputs. There is no cipher key and no label for one: the tweak of a block is its ChaCha20 key (section 5.3). The phrase arrives here in its canonical form (section 7.1), with 20 to 1000 characters; its bytes are the Argon2 password (section 7.2). Two files never share a key, because each has a salt of its own. K, the HMAC output that is not kept and the Argon2 output are wiped before `derive_keys` returns.

`derive_keys_130` makes the keys of format 1.3.0 in the same way with HMAC-SHA-512. K is the 64 bytes of a key file of eight keys, or 64 bytes of Argon2 output for a phrase, with the 32-byte salt of the container as the salt of Argon2 and the same two sets of parameters. One `Hmac512` keyed with K computes the three outputs:

```mermaid
flowchart TD
    in{"KeyInput"} -- phrase --> sc["argon2(variant, phrase, salt, 2^logm KiB, t, p)<br/>output 64 bytes"]
    in -- key file --> kf["8 keys, 64 bytes, from the file"]
    sc --> K["K, 64 bytes"]
    kf --> K
    K --> tk["tweakkey = HMAC-SHA-512(K, 'GroovyChaCha 1.3.0 tweak' + salt + nonce A + nonce B + nonce C), 64 bytes"]
    K --> ck["mackey = HMAC-SHA-512(K, 'GroovyChaCha 1.3.0 mac' + salt), 64 bytes"]
    K --> lm["lenmask = first byte of HMAC-SHA-512(K, 'GroovyChaCha 1.3.0 pad' + salt)"]
```

Every message fits in one block of SHA-512 with its padding; the longest, that of the tweak key, has 92 bytes. The tweak key takes the three nonces as well as the salt, so two files that share a salt still have tweak keys of their own, and the nonces are drawn before the keys are derived. K and the output that is not kept are wiped before `derive_keys_130` returns.

`derive_keys_140` makes the keys of format 1.4.0 in the same way, with the name `GroovyChaCha 1.4.0` in the labels and the byte n of the header after the label of the tweak key:

```mermaid
flowchart TD
    in{"KeyInput"} -- phrase --> sc["argon2(variant, phrase, salt, 2^logm KiB, t, p)<br/>output 64 bytes"]
    in -- key file --> kf["8 keys, 64 bytes, from the file"]
    sc --> K["K, 64 bytes"]
    kf --> K
    K --> tk["tweakkey = HMAC-SHA-512(K, 'GroovyChaCha 1.4.0 tweak' + n + salt + nonce A + nonce B + nonce C), 64 bytes"]
    K --> ck["mackey = HMAC-SHA-512(K, 'GroovyChaCha 1.4.0 mac' + salt), 64 bytes"]
    K --> lm["lenmask = first byte of HMAC-SHA-512(K, 'GroovyChaCha 1.4.0 pad' + salt)"]
```

The message of the tweak key has 93 bytes, those of the MAC key and the mask 54, and each fits in one block of SHA-512. n is in the tweak key alone: the keys of the segments depend on it, the MAC key and the mask do not, and the tag covers n in the header. Two files of one key file with the same salt and the same nonces at two levels have tweak keys of their own.

All three functions begin with `check_keys`: a key file must fit the format, four keys for formats 1.2.0 and 1.0.0 and eight for formats 1.3.0 and 1.4.0, or it is error 5, with the name of the key file and the number of keys the format needs in the message (`four.key (format 1.4.0 needs eight keys)`). A phrase fits every format. So no format takes half of a key file of eight keys as its key, and none stretches a key file of four.

### 5.2 One block

In formats 1.2.0 and 1.0.0 the block is 32 bytes. Block *i* of a file is XORed with the first 32 bytes of the ChaCha20 keystream block (RFC 8439, section 2.3) with the key `T_i`, the tweak of the block (section 5.3), the 12-byte nonce of the header and the block counter *i* mod 2^32:

`c_i = m_i XOR (the first 32 bytes of ChaCha20(T_i, nonce, i mod 2^32))`

Encryption and decryption are the same operation. The last 32 bytes of each 64-byte keystream block are not used.

```mermaid
flowchart TD
    st["state of 16 words: 4 constants, the key T_i (8 words),<br/>the counter i mod 2^32, the nonce (3 words)"] --> loop
    subgraph loop ["10 double rounds"]
        col["column round: 4 quarter rounds"] --> diag["diagonal round: 4 quarter rounds"]
    end
    loop --> add["the state added word by word"]
    add --> ks["64-byte keystream block"]
    ks --> first["its first 32 bytes"]
    m["m_i, 32 bytes"] --> x(("XOR"))
    first --> x
    x --> c["c_i, 32 bytes"]
```

In format 1.3.0 the block is 64 bytes, and block *j* is XORed with three whole keystream blocks, one of each stream, each with a key of its own (section 5.3), the nonce of its stream and the counter *j* mod 2^32:

`c_j = m_j XOR ChaCha20(T_j^A, nonce A, j mod 2^32) XOR ChaCha20(T_j^B, nonce B, j mod 2^32) XOR ChaCha20(T_j^C, nonce C, j mod 2^32)`

All 64 bytes of each keystream block are used. In format 1.4.0 block *j* takes the keys of its segment *s* = floor(*j* / 2^n) (section 5.3), with the same nonces and counter:

`c_j = m_j XOR ChaCha20(T_s^A, nonce A, j mod 2^32) XOR ChaCha20(T_s^B, nonce B, j mod 2^32) XOR ChaCha20(T_s^C, nonce C, j mod 2^32)`

Within a segment each stream is ChaCha20 under one key and one nonce at counters that follow each other. The block function is the same in every format.

A quarter round (`chacha20_quarter_round`) is additions of 32-bit words, XORs and rotations by 16, 12, 8 and 7 bits. The words of the state are read and written little-endian, whatever the byte order of the machine.

`chacha20_blocks(keys, counter, nonce, out, n)` in [chacha20.cpp](src/chacha20.cpp) runs *n* blocks: block *k* has the key at `keys + 32k` and the counter (`counter` + *k*) mod 2^32, and its 64 bytes of keystream go to `out + 64k`. It has two implementations that give the same bytes:

- The portable code runs one block at a time.
- The vector code runs many blocks at once, one in each 32-bit lane of the vector registers, each lane with its own key and counter: [chacha20_x86.cpp](src/chacha20_x86.cpp) with AVX2, 8 blocks at once (`chacha20_avx2`), and [chacha20_arm.cpp](src/chacha20_arm.cpp) with NEON, 4 blocks at once (`chacha20_neon`), behind [chacha20_simd.h](src/chacha20_simd.h). `chacha20_blocks` gives the vector code as many full groups as there are and runs the rest in the portable code.

`chacha20_blocks` uses the vector code where `chacha20_vector_available()` says that the build has it (the CMake option `GROOVYCHACHA_SIMD`, section 9) and the CPU can run it: on x86-64 when `cpu_has_avx2` of the platform layer says so (section 11.2), on arm64 always, because NEON is in every arm64 CPU. The choice is made when the program runs: `chacha20_vector_available` asks the CPU at its first call and keeps the answer in a static constant, since CPUID and XGETBV at every call would cost more than the eight blocks of a batch. The overload with a sixth argument, `vector`, lets a test make the choice.

### 5.3 The blocks of a file

The tweak `T_i` of block *i* is 32 bytes (`tweak(i, out)`): in format 1.2.0 HMAC-SHA-256 under the tweak key of the label `GroovyChaCha 1.2.0 block`, the 16 bytes of the salt and *i* as 8 bytes, most significant first, a message of 48 bytes; in format 1.0.0 HMAC-SHA-256 under the tweak key of the label `GroovyChaCha 1.0.0 block` and *i* as 8 bytes, a message of 32 bytes. Either message fits in one block of SHA-256, so a tweak of format 1.2.0 or 1.0.0 is two compressions with the pad states of the key. The cipher keeps the message without *i* (`head_`) and wipes it in its destructor. The whole output is the tweak; one HMAC output is one tweak. The first block of a file is number 0. The counter of block *i* is *i* mod 2^32, so it wraps after 2^32 blocks (128 GiB); every block has its own key.

`crypt(p, n, first)` works in place on *n* bytes, a multiple of 32, whose first block is block number `first` of the file. It computes the tweaks of eight blocks, hands them to `chacha20_blocks` with the counter of the first of them, so that the vector code gets full batches, XORs the first 32 bytes of each keystream block into its block, and goes on with the next eight. The tweaks and the keystream are wiped when the last block is done. A run that starts at a later block gives the same bytes as that part of a run from block 0.

There is no chaining between the blocks and no file-wide cipher key. A flipped ciphertext bit flips the same plaintext bit, as in any stream cipher; the tag, checked before anything is decrypted (section 4.3), is what refuses a changed file. The tweak key depends on every bit of K and on the salt, so every block of every file is encrypted with its own ChaCha20 key. The same holds in format 1.3.0, for the three keys of every block, and in format 1.4.0, for the three keys of every segment.

```mermaid
flowchart LR
    I["i, 8 bytes"] --> H["HMAC-SHA-256 with tweakkey<br/>of 'GroovyChaCha 1.2.0 block' + salt + i (format 1.2.0)<br/>or 'GroovyChaCha 1.0.0 block' + i (format 1.0.0)"]
    H --> T["T_i, 32 bytes"]
    T --> CC["ChaCha20 block<br/>key T_i, counter i mod 2^32"]
    N["nonce of the header"] --> CC
    CC --> F["first 32 bytes"]
    P["m_i"] --> X(("XOR"))
    F --> X
    X --> C["c_i"]
```

In format 1.3.0 every block has three keys of 32 bytes (`GroovyChaChaCipher130`). `keys_ab(j, out)` is HMAC-SHA-512 under the tweak key of the label `GroovyChaCha 1.3.0 block AB`, the 32 bytes of the salt and *j* as 8 bytes, most significant first, a message of 67 bytes: the first 32 bytes of the output are key A of block *j*, the last 32 key B. `keys_c(k, out)` is HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.3.0 block C`, the salt and *k* as 8 bytes, a message of 66 bytes: the first 32 bytes of the output are key C of block 2*k*, the last 32 key C of block 2*k* + 1. Either message fits in one block of SHA-512, so an output is two compressions with the pad states of the key, and a block takes three: one output for keys A and B and half an output for key C. The cipher keeps the two messages without the number (`head_ab_`, `head_c_`) and the three nonces, and wipes them in its destructor. The counter of block *j* is *j* mod 2^32, so it wraps after 2^32 blocks (256 GiB); the 64-bit number in the messages keeps the keys of blocks *j* and *j* + 2^32 apart.

In format 1.4.0 (`GroovyChaChaCipher140`) the keys are those of segment *s* = floor(*j* / 2^n) of block *j*, made in the same way with the labels `GroovyChaCha 1.4.0 segment AB` and `GroovyChaCha 1.4.0 segment C` and *s* in the place of *j*: `keys_ab(s, out)` hashes a message of 69 bytes, and `keys_c(k, out)` one of 68 whose output gives key C to segments 2*k* and 2*k* + 1. A segment takes three compressions for its 2^n blocks, 3/2^n for a block. 2^n divides 2^32, so the wrap of the counter falls at the end of a segment and no key meets one counter twice. `GroovyChaChaCipher130` and `GroovyChaChaCipher140` are one class, `GroovyChaChaCipher512`, made with the labels of the format and with n = 0 in format 1.3.0, where a segment is a block.

`crypt(p, n, first)` works in place on *n* bytes, a multiple of 64. It takes the blocks in batches of up to eight. For each block it takes the keys of its segment, and computes keys A and B only when the segment differs from that of the block before and the output for key C only when the pair of segments does, so that every output serves all the blocks it has keys for. For a batch it puts the keys of its blocks in three arrays, one for each stream, calls `chacha20_blocks` once for each stream with the nonce of the stream and the counter of the first block, and XORs all 64 bytes of each keystream block into its block. The keys, the outputs and the keystream are wiped when the last block is done. A run that starts at any later block gives the same bytes as that part of a run from block 0.

```mermaid
flowchart LR
    J["j, 8 bytes"] --> HAB["HMAC-SHA-512 with tweakkey<br/>of 'GroovyChaCha 1.3.0 block AB' + salt + j"]
    K2["floor(j / 2), 8 bytes"] --> HC["HMAC-SHA-512 with tweakkey<br/>of 'GroovyChaCha 1.3.0 block C' + salt + floor(j / 2)"]
    HAB --> TA["T_j^A: first 32 bytes"]
    HAB --> TB["T_j^B: last 32 bytes"]
    HC --> TC["T_j^C: first 32 bytes if j is even,<br/>last 32 if j is odd"]
    TA --> CA["ChaCha20 block<br/>key T_j^A, nonce A, counter j mod 2^32"]
    TB --> CB["ChaCha20 block<br/>key T_j^B, nonce B, counter j mod 2^32"]
    TC --> CCC["ChaCha20 block<br/>key T_j^C, nonce C, counter j mod 2^32"]
    P3["m_j, 64 bytes"] --> X3(("XOR"))
    CA -- "64 bytes" --> X3
    CB -- "64 bytes" --> X3
    CCC -- "64 bytes" --> X3
    X3 --> C3["c_j, 64 bytes"]
```

In format 1.4.0:

```mermaid
flowchart LR
    J4["j"] --> S4["s = floor(j / 2^n), 8 bytes"]
    S4 --> HAB4["HMAC-SHA-512 with tweakkey<br/>of 'GroovyChaCha 1.4.0 segment AB' + salt + s"]
    S4 --> K4["floor(s / 2), 8 bytes"]
    K4 --> HC4["HMAC-SHA-512 with tweakkey<br/>of 'GroovyChaCha 1.4.0 segment C' + salt + floor(s / 2)"]
    HAB4 --> TA4["T_s^A: first 32 bytes"]
    HAB4 --> TB4["T_s^B: last 32 bytes"]
    HC4 --> TC4["T_s^C: first 32 bytes if s is even,<br/>last 32 if s is odd"]
    TA4 --> CA4["ChaCha20 block<br/>key T_s^A, nonce A, counter j mod 2^32"]
    TB4 --> CB4["ChaCha20 block<br/>key T_s^B, nonce B, counter j mod 2^32"]
    TC4 --> CC4["ChaCha20 block<br/>key T_s^C, nonce C, counter j mod 2^32"]
    P4["m_j, 64 bytes"] --> X4(("XOR"))
    CA4 -- "64 bytes" --> X4
    CB4 -- "64 bytes" --> X4
    CC4 -- "64 bytes" --> X4
    X4 --> C4["c_j, 64 bytes"]
```

### 5.4 Padding

`pad32`, which only the tests call (in [seal_frozen.cpp](test/seal_frozen.cpp)), appends random bytes so the length becomes a multiple of 32, with at least one byte of padding (1 to 32 bytes). The last byte holds the number of data bytes in the last block (0 to 31) in its low five bits and three random bits above them, XORed with `lenmask`.

`unpad32` is only called after authentication has succeeded; it takes the low five bits of the last byte XOR `lenmask` as the length of the last block and wipes the bytes it removes. Both work in place on the caller's buffer.

`pad64` and `unpad64` do the same for formats 1.3.0 and 1.4.0 with blocks of 64 bytes: 1 to 64 bytes of padding, and the number of data bytes in the last block (0 to 63) in the low six bits of the last byte, with two random bits above them, XORed with `lenmask`.

## 6. File formats

### 6.1 Binary container

```mermaid
flowchart LR
    A["magic<br/>4 bytes<br/>G C 01 20 or G C 01 00"] --> B["KDF params<br/>4 bytes<br/>logm t p variant"] --> C["salt<br/>16 bytes"] --> D["nonce<br/>12 bytes"] --> E["ciphertext<br/>n x 32 bytes, n at least 1"] --> F["HMAC tag<br/>32 bytes"]
```

| Part | Size | Notes |
|---|---|---|
| Magic | 4 bytes | `G`, `C`, the major version of the format (1), minor*16+patch (0x20 for format 1.2.0, 0x00 for format 1.0.0, and 0x30 and 0x40 for formats 1.3.0 and 1.4.0 below) |
| KDF parameters | 4 bytes | `logm`, `t`, `p`, variant |
| Salt | 16 bytes | random, drawn when the file was made (in the tests, `seal_frozen`) |
| Nonce | 12 bytes | random, drawn with the salt; the nonce of ChaCha20 for every block |
| Header in all | 36 bytes | `HDR_LEN` |
| Ciphertext | a multiple of 32, at least 32 | every block XORed with the first 32 bytes of its ChaCha20 keystream block; the padding is 1 to 32 bytes |
| Tag | 32 bytes | HMAC-SHA-256 under the MAC key over header and ciphertext |
| Smallest container | 100 bytes | header, one block, tag |

A message of *b* bytes gives a container of 36 + 32 (floor(*b* / 32) + 1) + 32 bytes. The layout and the sizes are the same in formats 1.2.0 and 1.0.0. A container of format 1.3.0 has the same order of parts, with sizes of its own and three nonces:

```mermaid
flowchart LR
    A["magic<br/>4 bytes<br/>G C 01 30"] --> B["KDF params<br/>4 bytes<br/>logm t p variant"] --> C["salt<br/>32 bytes"] --> D["nonce A, nonce B, nonce C<br/>3 x 12 bytes"] --> E["ciphertext<br/>n x 64 bytes, n at least 1"] --> F["HMAC tag<br/>64 bytes"]
```

| Part | Size | Notes |
|---|---|---|
| Magic | 4 bytes | `G`, `C`, 1, 0x30 |
| KDF parameters | 4 bytes | as in the other formats |
| Salt | 32 bytes | random, drawn when the file was made (in the tests, `seal_130` of `seal_frozen`) |
| Nonces | 3 × 12 bytes | random, drawn with the salt: nonce A, nonce B and nonce C, the nonces of the three streams, none all zero and no two equal |
| Header in all | 76 bytes | `HDR_LEN_130` |
| Ciphertext | a multiple of 64, at least 64 | every block XORed with three whole keystream blocks; the padding is 1 to 64 bytes |
| Tag | 64 bytes | HMAC-SHA-512 under the MAC key over header and ciphertext |
| Smallest container | 204 bytes | header, one block, tag |

A message of *b* bytes gives a container of 76 + 64 (floor(*b* / 64) + 1) + 64 bytes in format 1.3.0. A container of format 1.4.0, the one that `seal` writes, is that of format 1.3.0 with the byte n after the KDF parameters:

```mermaid
flowchart LR
    A["magic<br/>4 bytes<br/>G C 01 40"] --> B["KDF params<br/>4 bytes<br/>logm t p variant"] --> N["n<br/>1 byte<br/>0 to 16"] --> C["salt<br/>32 bytes"] --> D["nonce A, nonce B, nonce C<br/>3 x 12 bytes"] --> E["ciphertext<br/>k x 64 bytes, k at least 1"] --> F["HMAC tag<br/>64 bytes"]
```

| Part | Size | Notes |
|---|---|---|
| Magic | 4 bytes | `G`, `C`, 1, 0x40 |
| KDF parameters | 4 bytes | as in the other formats |
| n | 1 byte | a segment has 2^n blocks: 8, 5 or 0 for the levels `medium`, `high` and `max`; `unseal` opens 0 to 16 (`N_MAX_140`) |
| Salt | 32 bytes | random, drawn in `seal` |
| Nonces | 3 × 12 bytes | random, drawn in `seal`: nonce A, nonce B and nonce C, the nonces of the three streams, none all zero and no two equal |
| Header in all | 77 bytes | `HDR_LEN_140` |
| Ciphertext | a multiple of 64, at least 64 | every block XORed with three whole keystream blocks under the keys of its segment; the padding is 1 to 64 bytes |
| Tag | 64 bytes | HMAC-SHA-512 under the MAC key over header and ciphertext, n included |
| Smallest container | 205 bytes | header, one block, tag |

A message of *b* bytes gives a container of 77 + 64 (floor(*b* / 64) + 1) + 64 bytes in format 1.4.0. `unseal` refuses with error 13 a magic of no format, a size that does not fit the format of the magic (no room for header, one block and tag, or a body that is no multiple of the block), and in format 1.4.0 an n above 16, before any key is derived.

The KDF parameters of a container are checked before use, also in a container made with a key file: `unseal` takes the four bytes only when they are one of the two sets that encryption writes (`kdf_written`: `ARGON2I_KDF` or `ARGON2ID_KDF`), and anything else is error 13, before Argon2 runs. The header is read before the tag can be checked, so this is what keeps a file from choosing a small table or a single pass for the phrase of whoever opens it. `kdf_ok` is the bound of the derivation code itself: `logm` (log2 of the Argon2 memory in KiB) 10 to 21, lanes `p` 1 to 8, so at most 2 GiB of memory, and the variant byte (header byte 7): 0 is Argon2id with passes `t` 1 to 4, 1 is Argon2i with `t` 3 to 8, anything else is rejected. Only a test reaches that range, with `KeyInput::any_kdf`, to seal and open containers with a table of 1 MiB. `seal` writes the parameters that `main` passes to it. With a phrase that is `DEFAULT_KDF`, which is `ARGON2I_KDF` (`logm=21, t=6, p=4, variant=1`: 2 GiB, six passes, four lanes), unless the word `argon2id` or `GROOVYCHACHA_ARGON2ID=1` asks for `ARGON2ID_KDF` (`logm=21, t=1, p=4, variant=0`: 2 GiB, one pass, four lanes; RFC 9106's first recommendation); section 4.1 has the order of the words and the variables. With a key file it is `KEYFILE_KDF`, the bytes of `ARGON2ID_KDF` (21, 1, 4, 0): no KDF runs for a key file and nothing reads them, but the tag covers them and `kdf_written` must accept them. Decryption reads the variant from the header and needs no word. `argon2` in `kdf.cpp` is one implementation for both variants: Argon2i is the data-independent addressing of the first half pass applied to every pass, with the type 1 in the address blocks and in the initial hash. All of this holds in every format: the four bytes stand at the same place in the header of each.

### 6.2 E-mail (armored) format

`high2low` appends a `0xFF` end marker, encodes the bytes with a 64-character alphabet (`0-9 : ;`, `A-Z`, `a-z`; three bytes become four characters), starts a new line after every 60 encoded characters, and wraps the result in a BEGIN line (N is the count of encoded characters) and an END line, each with an empty line before and after it:

```
*BEGIN GroovyChaCha 1.4.0 message, valid char: N
...
*END GroovyChaCha 1.4.0 message, CRC: C
```

with the name of the format of the container, `GroovyChaCha 1.4.0`, which the program writes, or for a text of an older release `GroovyChaCha 1.3.0`, `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`; the lines between them are the same for the same bytes.

C is the register of a CRC-32 over the bytes including the end marker (IEEE 802.3, reflected polynomial 0xEDB88320, initial value all ones, without the final inversion), written as a signed 32-bit number. The newline is LF, so equal containers give equal text. `low2high` first undoes the encoding another system may have given the text (`decode_text`: a UTF-8 byte order mark is removed, UTF-16 with a byte order mark becomes bytes), finds the first BEGIN line of any of the four formats, decodes exactly N valid characters while ignoring everything else (whitespace, line breaks, quoting damage, the surrounding mail text), finds the END line, checks the CRC-32 and removes the end marker. A line may end in LF, CR LF or CR. The BEGIN line must start at the beginning of a line, and the END line is looked for where the body ends and then at the beginning of every line after it, so a message whose tag lines are quoted or indented is not found. No BEGIN line of the four formats (a BEGIN line of any other format counts as none) is error 8; no END line of the format of the BEGIN line after the body, or a body shorter than N, is error 11; a CRC that differs is error 12. The CRC only catches transmission damage; authenticity comes from the HMAC checked afterwards in `unseal`. `low2high` gives the format of the tag lines to `run`, which passes it to `unseal`: a container of another format between them is error 13.

### 6.3 Key file

Four or eight keys of 16 hexadecimal digits, one per line, the first word of the line; the rest of the line is a comment. Empty lines and lines that start with `;` are skipped, and spaces and tabs before a key are allowed. After the fourth key the next line that is neither empty nor a comment decides: when its first word is a key, the file has eight keys, and the three such lines after it must hold keys as well (error 5 otherwise); when it is anything else, the file has four keys, and that line and the rest are not read, as the text after the keys of `sample.key` is not. What follows the eighth key is not read. `readkeyfile` returns the number of keys, which `KeyInput::nkeys` keeps. It passes the file through `decode_text` first and takes LF, CR LF and CR as line endings, so a key file saved by an editor on another system, with a UTF-8 byte order mark or as UTF-16 with a byte order mark, gives the same keys. The text is read by `readsecretfile` into a `SecretBuf`, the locked and wiped buffer that also holds the phrase, and the digits are decoded by `hex_digit` without a branch or a table index on them. A file that cannot be read is error 1; anything else that is not four or eight such keys is error 5, which names the file and never its contents.

The four keys are the 32 bytes of K of formats 1.2.0 and 1.0.0, the key of the HMAC-SHA-256 that derives every key of a container (section 5.1), so all 256 bits count; the eight keys are the 64 bytes of K of formats 1.3.0 and 1.4.0, the key of their HMAC-SHA-512, so all 512 bits count. A key file fits the formats of its size only: `derive_keys`, `derive_keys_130` and `derive_keys_140` stop with error 5 for a key file of eight keys in formats 1.2.0 and 1.0.0 and for one of four in formats 1.3.0 and 1.4.0 (section 5.1), so a key file of four keys opens files and encrypts nothing. Releases 1.0.0 to 1.2.3 read the first four keys of a key file of eight and ignore the rest; [README.md](README.md), section 7, warns against giving them one.

## 7. Phrase input

```mermaid
stateDiagram-v2
    [*] --> Prompt
    Prompt --> Eof : end of input
    Eof --> [*] : exit 10
    Prompt --> Refused : no canonical form
    Refused --> Prompt : terminal
    Refused --> [*] : piped input, exit 10
    Prompt --> Confirm : valid, encrypting on a terminal
    Prompt --> Accepted : valid, otherwise
    Confirm --> Prompt : phrases differ
    Confirm --> Accepted : phrases equal
    Accepted --> [*] : canonical form returned
```

`getphrase` asks with `Enter key phrase (20 to 1000 characters): ` and, when encrypting on a terminal, a second time with `Repeat key phrase: `. Echo is switched off on a terminal, and switched back on by a destructor however the prompt is left; a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP restores it too and flushes the typed input, and after SIGCONT the echo goes off again. If the echo cannot be switched off, `read_secret_line` reads nothing and the program stops with error 10. (On Windows the console mode switches the echo off; a Windows console delivers the line as UTF-16, which `utf16_to_utf8` turns into UTF-8 in constant time, and a line that starts with Ctrl+Z is the end of the input; section 11.2.) The phrase is read by `read_secret_line` of the platform layer with `read(2)`, one byte at a time (on Windows with `ReadFile`, or with `ReadConsoleW` from a console), into a `SecretBuf` that is reserved once for all that is kept of a line, 16002 bytes, so no stdio buffer holds a copy and the buffer never grows: what a line has beyond that is read and not kept, and `canonical_phrase` refuses the line as too long (section 7.1). Piped input is read once and never confirmed. The confirmation compares canonical forms: their lengths, and then their bytes with `ct_equal`.

### 7.1 The canonical form of a phrase

What a terminal or a pipe delivers for one typed phrase differs between systems, keyboards and shells. `canonical_phrase` in [text.cpp](src/text.cpp) turns the line it is given into the bytes that are hashed, in these steps, the same ones for encryption and decryption:

| Step | What | If it fails |
|---|---|---|
| 1 | Remove one trailing CR | |
| 2 | The bytes must be well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF | refused |
| 3 | No control character (U+0000-001F, U+007F-009F), so no tab and no escape sequence of an arrow key | refused |
| 4 | Normalise: compatibility decomposition, removal of the code points with the property Default_Ignorable_Code_Point, canonical ordering, canonical composition. This is NFKC of the text without its invisible characters | |
| 5 | Remove trailing spaces | |
| 6 | At least 20 and at most 1000 code points must be left | refused |

Step 4 makes one phrase of an accent typed as a separate character, of full-width and half-width forms, of no-break and other spaces and of ligatures, and removes zero width characters, soft hyphens, direction marks, variation selectors and a byte order mark. Leading spaces, case and look-alike characters are left as they are. A line of more than 16000 bytes, a CR at its end not counted, is refused as too long before step 1 and without being looked at: that is 16 bytes for each of the 1000 code points, and `test_primitives` computes from the tables that a code point of the canonical form needs no more than that when it is typed in its parts. A refused phrase is asked again on a terminal and is error 10 otherwise; that happens before the key derivation, so an unusable phrase never costs the 2 GiB of Argon2 and never ends in error 13.

**These rules are part of the file format**: they decide which keys a phrase gives. So are the tables in [unicode_tables.h](src/unicode_tables.h), which [tools/gen_unicode.cpp](tools/gen_unicode.cpp) makes from the Unicode Character Database, version 18.0.0: 5982 decompositions, 422 ranges of combining classes, 961 composition pairs and 17 ranges of ignorable code points; Hangul syllables are computed. Characters that a later Unicode version adds pass through unchanged. `test_primitives` compares a SHA-256 of the tables with a stored value, so that tables of another version cannot slip in under the same format name.

**The canonical form is computed in constant time.** No branch, no memory address and no division depends on the characters of the phrase, and every loop runs to a bound that follows from the number of bytes of the line. `phrase_scan` in [text.cpp](src/text.cpp) does steps 1 to 6 in this way:

- The UTF-8 check and the decoding are one pass with its state in masks. A code point is put in the slot of its first byte; the slots of its other bytes hold nothing.
- Decomposition: every slot is compared with all 5982 entries of the table, and a Hangul syllable is taken apart with multiplications where the definition divides. What slot $i$ becomes goes to the cells from $6i$ on. Six cells for every byte are enough: the longest decomposition has 18 code points and replaces the three bytes of U+FDFA, and a code point of two or of four bytes becomes at most three.
- Every cell is compared with all 17 ranges of ignorable code points and all 422 ranges of combining classes.
- Canonical ordering is one sort of all cells, by the number of the starter before them, their class and their place. The sort is the merge exchange of Knuth (*The Art of Computer Programming*, volume 3, algorithm 5.2.2M): which cells are compared depends on their number alone, and two cells change places through a mask.
- Composition is one pass. The starter is kept in a variable while marks may still join it and is written when the next starter comes, with the place where it stood; every pair is compared with all 961 pairs of the table and with the arithmetic of Hangul.
- Every code point becomes four cells of one byte of UTF-8, and a second sort brings the bytes into their order and next to each other. One pass from the end drops the trailing spaces and counts the bytes and the code points.

A choice between two values is made with a mask (`sel`, and `sel64` for 64-bit values), never with a branch, and `value_barrier` stands where a mask is made, so that the compiler cannot turn it back into one. `canonical_phrase` is `phrase_scan` and the branches on what it found: whether the phrase can be used, and how long its canonical form is. So what an observer of the time or of the cache can learn of a phrase is the number of bytes of the line, the number of bytes of its canonical form, which is the length of what Argon2 is given, and the refusal. `normalize`, by which the tests reach step 4, is the same code with 18 cells for a code point.

A cell is a 64-bit word (the code point in 21 bits, its place in 17, its class in 8, the number of its starter in 17) and a byte cell a 32-bit word. They are in vectors with `LockedAllocator` like the phrase itself, so they are locked, wiped and unmapped when released, and the arrays on the stack that hold a decomposition are wiped before they are left. When the canonical form is made, the phrase is given a buffer of its own size, and the larger ones of the reader and of the normalisation are wiped and released before the keys are derived.

### 7.2 From the phrase to the keys

The bytes of the canonical phrase are the password of Argon2 (RFC 9106, version 0x13; `argon2` in [kdf.cpp](src/kdf.cpp)), and the salt is the salt of the container, 16 bytes, or 32 in formats 1.3.0 and 1.4.0. The output is K, 32 bytes, or 64 in formats 1.3.0 and 1.4.0, from which every key follows as it does with a key file (section 5.1).

| Parameters | Variant byte | Memory | Passes | Lanes | Written when |
|---|---|---|---|---|---|
| `ARGON2I_KDF`, which is `DEFAULT_KDF` | 1, Argon2i | 2 GiB (`logm` 21) | 6 | 4 | nothing asks; the word `argon2i`; `GROOVYCHACHA_ARGON2I=1` |
| `ARGON2ID_KDF` | 0, Argon2id | 2 GiB (`logm` 21) | 1 | 4 | the word `argon2id`; `GROOVYCHACHA_ARGON2ID=1` |

Argon2i addresses its memory independently of the phrase in every pass, which is what a machine shared with untrusted code needs, and runs more passes (RFC 9106, section 7.2). Argon2id does so only in the first half of the first pass, and is about four times faster. On the machine of the measurements a phrase adds about 7.7 s to a run with Argon2i and about 1.8 s with Argon2id ([TESTING.md](TESTING.md), section 7).

Against a guess of the phrase both variants make the attacker fill 2 GiB for every guess that runs at the same time: 6 · 2^21 block compressions with Argon2i, 2^21 with Argon2id. Six passes are more than RFC 9106, section 7.2, asks of Argon2i with 2 GiB to rule out the known time-memory trade-offs; for one pass of Argon2id the same section gives a reduction of the time-area product by a factor of about 2.1 as the best known attack ([ANALYSIS.md](ANALYSIS.md), section 9).

The choice is made when encrypting (section 4.1) and written in header bytes 4 to 7, which the tag covers. Decryption runs what the header says, which must be one of the two sets that encryption writes (`kdf_written`, section 6.1). Before the table is allocated `argon2` checks that the machine has the memory (error 7). The table is a `memfd_secret` mapping where the kernel (5.14 and later) and the lock limit allow it, and otherwise an ordinary private mapping that is locked in RAM when `RLIMIT_MEMLOCK` allows it; with `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` a table that cannot be locked is error 15 (section 12).

## 8. Error handling

All failures end in `errorexit(code)`, which prints a message to stderr and throws `ExitError{code}`; `main` catches it, and `bad_alloc` (reported as error 7), and passes the code to `exit_process`. There is no `exit` call on an error path, because `exit` would skip the destructors that wipe the keys, the cipher state and the data buffer. Nothing else uses exceptions, and nothing may catch `ExitError` except `main` and the tests. The global `errarg` carries the file name or argument for the message. Key-file errors name only the file. Number 16 is not used.

| Code | Raised by | Meaning |
|---|---|---|
| 0 | | success |
| 1 | `readfile`, `readkeyfile` | cannot read (open failure, directory, read error) |
| 2 | `writefile` | cannot write (also refuses a symbolic link as output, on Windows any reparse point, and on Linux a FIFO that belongs to another user; the output is a temporary file (mode 0600 on Linux) that replaces the target only when it is complete and flushed to the disk, and is removed on every failure and when a signal ends the program while it writes; on Linux it has no name until it is complete, and on Windows it carries the mark that deletes it, so the system frees it when the process is ended) |
| 3 | `run`, `parse_args` | fewer than four or more than seven arguments; no arguments at all prints the usage text |
| 4 | `parse_args`, `run`, `wmain` | an invalid option (`format=` among them), or an invalid value of `act=` or `level=`; `GROOVYCHACHA_LEVEL` with a value that names no level, when encrypting without the word; on Windows an argument that is not valid UTF-16 |
| 5 | `readkeyfile`, `derive_keys`, `derive_keys_130`, `derive_keys_140` | faulty key file; a key file that does not fit the format, four keys for formats 1.2.0 and 1.0.0 and eight for formats 1.3.0 and 1.4.0, so four keys when encrypting (the message names the file and the number of keys the format needs) |
| 6 | `run` | the output is the same file as the input or as the key file |
| 7 | `argon2`, `main` | out of memory: the machine has less than 2 GiB available for the KDF, or an allocation failed |
| 8 | `low2high` | no BEGIN line of any of the four formats |
| 9 | `parse_args` | a duplicate argument, `level=` twice included; `argon2i` with `argon2id`; `phrase` with `key=` |
| 10 | `parse_args`, `getphrase` | a missing argument; `argon2i` or `argon2id` when encrypting with a key file; a phrase that is refused when the input is not a terminal; the end of the input at the prompt (Ctrl+D, or Ctrl+Z in a Windows console); a terminal or console whose echo cannot be switched off |
| 11 | `low2high` | no END line of this format, or a body shorter than the count of the BEGIN line |
| 12 | `low2high` | CRC mismatch |
| 13 | `unseal`, `seal` | authentication failed: wrong key, damaged data, a file that is of no format, a container of another format than its tag lines, KDF bytes that encryption does not write, or in format 1.4.0 an n above 16; `seal` refuses such an n as well |
| 14 | `randbytes`, `seal` | the system random generator failed or returned an all-zero salt or nonce, or two equal nonces |
| 15 | `argon2` | the 2 GiB could not be locked in RAM and `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` is given (`KeyInput::require_lock`) |

## 9. Build and test structure

This section describes how the build is put together. What the tests prove, the local check list, the rules for writing a test and what the tests cannot show are in [TESTING.md](TESTING.md).

[CMakeLists.txt](CMakeLists.txt) is the only build. It refuses any target but Linux, macOS or Windows on x86-64 or arm64 (and s390x for the big-endian test build, `GROOVYCHACHA_BIG_ENDIAN_TEST`), and any compiler but GCC or Clang (Apple clang on macOS), or MSVC on Windows (MinGW-w64 GCC builds the Windows code for the local compile check); it asks the compiler which architecture it targets (`__x86_64__` or `_M_X64`, `__aarch64__` or `_M_ARM64`), not `CMAKE_SYSTEM_PROCESSOR`; a universal macOS build (`CMAKE_OSX_ARCHITECTURES` with two entries) targets both. It builds the units except `main.cpp` as the library `groovychacha_core`, with the platform file of the system ([platform_posix.cpp](src/platform_posix.cpp) or [platform_win32.cpp](src/platform_win32.cpp)), then `groovychacha`, `test_primitives`, `test_e2e`, the scan library `groovychacha_core_scan` and the scan binary `groovychacha_scan` (the same sources with `GROOVYCHACHA_RESIDUE_SCAN`), the preloaded scanner `residue_scan.so` (Linux), and `ct_valgrind` (Linux) and `ct_timing`, all with C++11 and no compiler extensions. GCC and Clang: `-Wall -Wextra`, and `-O2` with no `-DNDEBUG` in a Release build. MSVC: `/W4 /utf-8`, `/O2 /Ob2` with no `/DNDEBUG`, and the C and C++ runtime linked in (`/MT`); MinGW links them in with `-static`. On Windows the program and the scan binary link `bcrypt` and `advapi32`, and `test_primitives` also `psapi`. On macOS the program is signed after the link (`GROOVYCHACHA_CODESIGN`, section 12).

[CMakePresets.json](CMakePresets.json) has seven presets, each with its directory under `build/` and the generator Ninja, which compiles on every thread of the machine:

| Preset | What |
|---|---|
| `default` | Release |
| `ci` | Release, warnings are errors: the local check before a commit |
| `universal` | `ci` for macOS as one file for arm64 and x86-64 (`CMAKE_OSX_ARCHITECTURES=arm64;x86_64`, deployment target 11.0): the build of the macOS release; `ctest` tests the slice of the Mac it runs on |
| `debug` | Debug, warnings are errors (no `_FORTIFY_SOURCE`) |
| `arm64` | `ci` cross-built for Linux on arm64 with [cmake/aarch64-linux-gnu.cmake](cmake/aarch64-linux-gnu.cmake) (`aarch64-linux-gnu-g++`, emulator `qemu-aarch64 -L /usr/aarch64-linux-gnu`); its test preset sets `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`, so that QEMU user mode (through `binfmt_misc`) also finds the arm64 C library for the programs that `test_e2e` starts |
| `s390x` | `ci` cross-built for Linux on s390x, a big-endian CPU, with [cmake/s390x-linux-gnu.cmake](cmake/s390x-linux-gnu.cmake) and `GROOVYCHACHA_BIG_ENDIAN_TEST=ON`, a test build only: the unit tests and the test `interop` against the program of `build/ci` (`GROOVYCHACHA_INTEROP_PEER`), under QEMU user mode with `QEMU_LD_PREFIX=/usr/s390x-linux-gnu` |
| `mingw-x86_64` | `ci` cross-built for Windows on x86-64 with MinGW-w64 GCC ([cmake/x86_64-w64-mingw32.cmake](cmake/x86_64-w64-mingw32.cmake)): it compiles and links the Windows code with warnings as errors; nothing runs (no test preset) |

`cmake --preset ci && cmake --build --preset ci && ctest --preset ci` builds and tests the program; the test presets print every line of a test (`verbose`).

| Option | Default | What |
|---|---|---|
| `GROOVYCHACHA_WERROR` | OFF | warnings are errors (ON in every preset but `default`) |
| `GROOVYCHACHA_BUILD_TESTS` | ON | the tests |
| `GROOVYCHACHA_HARDEN` | ON | the hardening flags of [cmake/harden.cmake](cmake/harden.cmake) and the test `hardening` (section 12) |
| `GROOVYCHACHA_OPT_LEVEL` | 2 | the `-O` level of the Release build; the constant-time checks run it at 0, 2 and 3 |
| `GROOVYCHACHA_TIMING_TESTS` | OFF | the statistical timing test `ct_timing` |
| `GROOVYCHACHA_TIMING_SCALE` | 1 | the sample multiplier of `ct_timing` (10 for a long run) |
| `GROOVYCHACHA_STATIC` | OFF | Linux: `groovychacha` and `groovychacha_scan` as static PIEs (`-static-pie`); the test programs stay dynamic, and the preloaded scanner is left out. A Windows build links its runtime in already |
| `GROOVYCHACHA_CODESIGN` | ON | macOS: sign the program after the link with the hardened runtime and no entitlements |
| `GROOVYCHACHA_CODESIGN_IDENTITY` | `-` | macOS: the identity of the signature; `-` is ad hoc, a Developer ID name signs for distribution and adds the secure timestamp |
| `GROOVYCHACHA_SANITIZE` | OFF | AddressSanitizer and UndefinedBehaviorSanitizer; no `_FORTIFY_SOURCE`, no residue scan, no address-space limit |
| `GROOVYCHACHA_FUZZ` | OFF | Clang on Linux, not in a cross build: the fuzzer `fuzz_parsers` and its control `fuzz_control`, compiled from the sources of the library with libFuzzer and both sanitizers; `GROOVYCHACHA_BUILD_TESTS=OFF` leaves the other tests out |
| `GROOVYCHACHA_SIMD` | ON | the vector code of ChaCha20: AVX2 on x86-64, NEON on arm64 |
| `GROOVYCHACHA_BIG_ENDIAN_TEST` | OFF | the s390x test build (the preset `s390x`): the portable ChaCha20 (`GROOVYCHACHA_SIMD` forced OFF), the program, `test_primitives` and `test_e2e`, and the tests `primitives` and `interop`; [common.h](src/common.h) allows s390x only with it |
| `GROOVYCHACHA_INTEROP_PEER` | empty | with `GROOVYCHACHA_BIG_ENDIAN_TEST`: the build directory of a little-endian build whose program the test `interop` exchanges files with ([cmake/interop_test.cmake](cmake/interop_test.cmake)) |
| `GROOVYCHACHA_REGENERATE_UNICODE` | empty | a directory with the Unicode data files (filled by [tools/fetch_ucd.sh](tools/fetch_ucd.sh)); adds the targets `regenerate_unicode` and `check_unicode` and the test `unicode_check` |
| `GROOVYCHACHA_BOOK` | OFF | the targets `book` and `book_check` of the book ([doc/README.md](doc/README.md)) |

`GROOVYCHACHA_SIMD` adds [src/chacha20_x86.cpp](src/chacha20_x86.cpp) (with `-mavx2`; MSVC needs no flag) or [src/chacha20_arm.cpp](src/chacha20_arm.cpp) (no flag: NEON is in the arm64 baseline) to the library, whichever the compiler's target is (both in a universal macOS build), with the flag on that file only (section 11.3), and the definition `GROOVYCHACHA_SIMD` on `chacha20.cpp`. `-DGROOVYCHACHA_SIMD=OFF` builds the portable ChaCha20 only.

`-DGROOVYCHACHA_REGENERATE_UNICODE=dir` adds `regenerate_unicode`, `check_unicode` and the test `unicode_check`, for [src/unicode_tables.h](src/unicode_tables.h) and [tools/gen_unicode.cpp](tools/gen_unicode.cpp): `dir` holds the Unicode data files, which [tools/fetch_ucd.sh](tools/fetch_ucd.sh) downloads and checks against stored SHA-256 sums, and the notice comes from [LICENSE.Unicode](LICENSE.Unicode); the tables belong to the file format, so `regenerate_unicode` is only for a new format. `check_unicode` confirms that the committed tables are exactly what the generator makes of those files and runs [test/unicode_conformance.cpp](test/unicode_conformance.cpp) on the conformance file of that Unicode version. [cmake/generate.cmake](cmake/generate.cmake) runs a tool and writes its output to a file, so no shell redirection is needed.

The target `sbom` (Linux, macOS) runs [tools/gen_sbom.sh](tools/gen_sbom.sh) on the built binary and writes `groovychacha.cdx.json` into the build directory: a CycloneDX 1.5 SBOM with the binary's SHA-256, the shared libraries that the binary names (found where its compiler finds them, one component per distribution package with version, purl and file hashes), or the archives of the C and C++ runtime for a static binary, the Unicode data that is compiled in (its only third-party material), the platform (`linux-x86_64` or `linux-aarch64`, or what `SBOM_PLATFORM` says), the names of the file formats, the compiler and the source commit. It asks the binary and its compiler, not the machine, so the SBOM of the arm64 cross build describes that build. For a Windows binary (PE), which the release workflow hands to the script in Git Bash, the platform comes from the machine field of the PE header (`windows-x86_64` or `windows-arm64`), the compiler from `SBOM_COMPILER_NAME` and `SBOM_COMPILER_VERSION`, and the one library component is the C and C++ runtime of the compiler, which is linked in. For a macOS binary (Mach-O) the platform comes from its architectures (`macos-universal`, `macos-arm64` or `macos-x86_64`, by `lipo`) and every library it names (`otool -L`) is a component with its version; they live in the shared cache of the system, so there is no file to hash. It is generated rather than committed because it holds the hash of the binary.

`-DGROOVYCHACHA_BOOK=ON` adds two targets for the book: everything that these documents say, as one PDF that stands alone and names no other document, set from a manuscript of its own in [doc/book/](doc/book/), a chapter to a file. `book` builds it into `book/GroovyChaCha.pdf` of the build directory in two stages: pandoc with [filter.lua](doc/book/filter.lua) turns the chapters into one LaTeX file, and LuaLaTeX sets that file with the layout of [book.tex](doc/book/book.tex). It needs pandoc and LuaLaTeX, and for a diagram that changed the Mermaid command line; the workflows build the book for a push and a release, so this is never part of a normal build. `book_check` needs none of them: it lists the sections of the documents whose text changed since it was carried into the book. Both run [doc/book/build.sh](doc/book/build.sh). [doc/README.md](doc/README.md) has the build, the conventions of the manuscript and how the book is kept in step with the documents.

The CTest tests:

| Test | Built when |
|---|---|
| `primitives` | always |
| `hardening` | `GROOVYCHACHA_HARDEN`, not in the s390x test build; on macOS it checks the architectures of `CMAKE_OSX_ARCHITECTURES` and, with `GROOVYCHACHA_CODESIGN`, the signature |
| `e2e` | always but in the s390x test build; with `--scan-exe` unless sanitized, with `--scan-lib` on Linux unless static, sanitized or cross-built, with `--no-address-limit` when sanitized or cross-built |
| `interop` | the s390x test build only: it and the build of `GROOVYCHACHA_INTEROP_PEER` make the interop files and each opens all of them |
| `ct_valgrind`, `ct_valgrind_detects_a_leak` (label `constant-time`) | Linux; `valgrind` and `valgrind/memcheck.h` are there, and the build is neither a cross build nor sanitized |
| `ct_branches` (label `constant-time`) | Linux; `bash` is there; `OBJDUMP` is the objdump of the target |
| `ct_timing` (label `constant-time`, `RUN_SERIAL`: nothing else of the build runs beside it) | `GROOVYCHACHA_TIMING_TESTS` |
| `unicode_check` | `GROOVYCHACHA_REGENERATE_UNICODE` |
| `fuzz_parsers`, `fuzz_parsers_detects_a_fault` | `GROOVYCHACHA_FUZZ` |

```mermaid
flowchart LR
    src["src/*.cpp<br/>all but main"] --> core["groovychacha_core<br/>library"]
    src --> corescan["groovychacha_core_scan<br/>GROOVYCHACHA_RESIDUE_SCAN"]
    main["src/main.cpp"] --> groovychacha["groovychacha<br/>CLI binary"]
    core --> groovychacha
    main --> scan["groovychacha_scan"]
    corescan --> scan
    rc["test/residue_core.cpp"] --> scan
    rc --> pre["residue_scan.so"]
    core --> tp["test_primitives"]
    core --> e2e["test_e2e"]
    core --> ctv["ct_valgrind, ct_timing"]
    groovychacha --> e2e
    scan --> e2e
    pre --> e2e
    tp --> ctest["ctest"]
    e2e --> ctest
    ctv --> ctest
```

- `test_primitives` checks BLAKE2b, Argon2's $H'$, SHA-256, HMAC-SHA-256, SHA-512, HMAC-SHA-512, Argon2i and Argon2id, ChaCha20 and CRC-32 against published vectors (section 1), and the KDF bounds and the two sets of KDF bytes that a file may carry. ChaCha20 runs the vectors of RFC 8439 on the portable code and on the vector code (every vector as 16 blocks, so that the vector code runs), the two codes are compared on 1000 random cases (keys, nonces, 1 to 40 blocks, counters that run over 2^32; a loud skip where the build or the CPU has no vector code), and a changed key bit must change 192 to 320 of the 512 bits of a keystream block; an info line gives the speed of the keystream of each code into memory and which one the program uses. For formats 1.2.0 and 1.0.0 it pins the keys that `derive_keys` makes of a fixed key file and salt, the tweaks of blocks 0 and 259, ten blocks (one call of the vector code and two blocks more) and six blocks from block 2^32 - 3 (the counter wrap) to answers computed by an independent implementation; for format 1.3.0 the keys that `derive_keys_130` makes of a fixed key file, salt and nonces and of a phrase through Argon2i and through Argon2id, keys A and B of blocks 0, 1 and 259 and key C of blocks 0 and 1 and of blocks 258 and 259, ten blocks and six blocks from block 2^32 - 3, whose first block is odd, and it opens a container that implementation sealed; for format 1.4.0, with the inputs of format 1.3.0, the tweak key that `derive_keys_140` makes at n of 0, 1, 5, 8 and 16, the MAC key and the mask, the keys of a phrase through Argon2i and through Argon2id, keys A and B of segments 0, 1 and 259 and key C of segments 0 and 1 and of segments 258 and 259 at n = 8, runs of blocks across the ends of segments at n of 0, 1, 5 and 8 and six blocks from block 2^32 - 3 at n of 0, 5 and 8, and it opens containers that implementation sealed at n of 8, 1 and 16. It checks that a phrase gives the keys of a key file with its 32 bytes of Argon2 output in formats 1.2.0 and 1.0.0, `pad32`, `unpad32`, `pad64` and `unpad64`, the table of the formats and which format a magic names, the levels and their names, the container with a key file and with a phrase in every format (size, magic, a fresh salt and nonce, three nonces that differ in formats 1.3.0 and 1.4.0, error 13 with nothing decrypted for a changed byte, another key, another magic, the magic or the tag lines of another format, a cut container and KDF bytes that encryption does not write), every n from 0 to 16 in the header of format 1.4.0 and an n above it refused before any key is derived, the cipher with random keys in every format (1000 blocks there and back, equal plaintext blocks, bits of the tweak key, of the nonces and in formats 1.3.0 and 1.4.0 of the salt, the tweak or the keys per block index, and in format 1.4.0 that every block has the keys of its segment for every n from 0 to 16, a run from a later block against that part of a whole run), that a changed bit of the key or of the salt changes every derived key, a bit of a nonce of formats 1.3.0 and 1.4.0 its tweak key and nothing else, and n the tweak key of format 1.4.0 and nothing else, that the keys and tweaks of the formats differ, that a bit of the salt changes a tweak of format 1.2.0 and none of format 1.0.0, that a key file fits its format only (error 5 with the number of keys the format needs), and that the destructors of `GroovyChaChaCipher`, `GroovyChaChaCipher130`, `GroovyChaChaCipher140`, `KeyMaterial` and `KeyMaterial130` leave nothing that depends on a key. It also checks that errors are `ExitError` exceptions, `ct_equal`, the key file parser (four and eight keys, text after the fourth and the eighth key, five to seven keys, comments, tabs, a missing final newline, every byte value in a digit place, and every kind of faulty key file), the e-mail text (written with LF only, in every format with the same lines between the tag lines, a known answer in every format, tag lines of two formats refused, read with every line ending, as UTF-16, inside a mail message, with counts and CRCs out of range), size arithmetic, `Buf` and `SecretBuf` across the page and 64 KiB thresholds, and, where the limits allow, `scrub_stack`, `lock_stack`, `SecretBuf` locking and unlocking, `lock_memory` past the limit and `secret_map`; `available_memory`; and, last, `harden_process` read back from the kernel. For text from other systems it checks `decode_text`, one key file in other line endings and encodings, a table of normalisation cases, which phrases are refused and for what reason, which spellings give the same canonical phrase, that the normaliser of the program gives what the plain one in [text_reference.cpp](test/text_reference.cpp) gives, every Hangul syllable, the UTF-8 that `utf16_to_utf8` makes of a line of a Windows console against the plain conversion of the tests, the sort of the normaliser on every input of zeros and ones up to 12 elements, the bounds of its layout, the longest phrase and the longest line, and the hash of the Unicode tables.
- `unicode_conformance` (run by `check_unicode`, not part of `ctest` without the option, because it needs a file that is not in the repository) runs the complete `NormalizationTest.txt`: every line must give its NFKC column from each of its five columns, every code point the file does not list must be left alone, and the folding of a phrase must give one result for the five columns of a line, hold no ignorable code point and do nothing when applied twice. Every result is compared with that of the plain normaliser in [text_reference.cpp](test/text_reference.cpp), and so are the canonical forms of 20000 random strings of code points and of 20000 random lines with wrong bytes, cuts and control characters.
- `test_e2e` runs the real binary (the operating system comes in through [test_os.h](test/test_os.h) and [test_os_posix.cpp](test/test_os_posix.cpp) or [test_os_win32.cpp](test/test_os_win32.cpp) only): the fixtures (`hello.gcha` and [test/format-1.0.0/](test/format-1.0.0/) of format 1.0.0, [test/format-1.2.0/](test/format-1.2.0/) of format 1.2.0, [test/format-1.3.0/](test/format-1.3.0/) of format 1.3.0, [test/format-1.4.0/](test/format-1.4.0/) of format 1.4.0, with the 300 blocks of `segments.txt` at n of 0, 1, 5 and 8), round trips in all four modes for sizes around the block at every level, the word `level=` and the variable `GROOVYCHACHA_LEVEL` (which n is written, which goes first, `medium` without either, values in any case, values that name no level, `format=` refused and `GROOVYCHACHA_FORMAT` not read, a file of every format opened with any word of a level, a container under the magic or between the tag lines of another format), key files of four and of eight keys that do not fit the format (error 5 with its message), phrase mode (2 GiB), `requirelock` and `GROOVYCHACHA_REQUIRE_LOCK`, the words and variables that choose the phrase KDF, a file whose KDF bytes are not those that encryption writes, the count of the arguments and the usage text, wrong keys, a key that differs in one bit, a wrong phrase, tampering, repeated plaintext blocks, a fresh salt, files of another version, each in every format, every key bit of a key file of four keys and of one of eight, key files and e-mail text with CR LF, CR, a byte order mark and as UTF-16, a phrase piped with a byte order mark, trailing spaces and CR LF or typed another way, refused phrases, data with CR, LF, 0x1A and NUL, file names outside ASCII, the same file under other spellings and through links, the warning about a key file that other users can read, the output through a temporary file (links, a failed run, a run that a signal ends while it writes, a run that is killed when it starts to write) and into a FIFO, a message with a file name outside ASCII, that the sources are ASCII with LF line endings, the phrase typed into a pseudo-terminal (a pseudo-console on Windows, where the end of input is Ctrl+Z), on Windows what PowerShell 5.1, PowerShell 7 and `cmd.exe` hand to the program through a pipe and a redirection, and the memory residue scan. `test_e2e --interop-make` and `--interop-check` (not part of CTest) make files with one build and open the files of all builds ([TESTING.md](TESTING.md), section 6); `test_e2e --nfc-phrase` prints the non-ASCII phrase of the fixtures.
- `fuzz_parsers` (with `GROOVYCHACHA_FUZZ`) is a libFuzzer entry whose first byte chooses the code it feeds and the format, one of the four, which the cases that write write (format 1.4.0 with an n of 0 to 12 from the same byte, the others through `seal_frozen`) and whose number of keys the cases that read are given: the e-mail text and then the container, the container alone, the phrase, a round trip through the e-mail text, or a round trip through a container with a key file. An `ExitError` is an answer; a report of a sanitizer, or other data after a round trip, fails the test.

## 10. Design notes for maintainers

- **The code is a copy.** GroovyChaCha is a copy of HappyAES 1.1.0 (commit 4cea0fa of the repository avw1ein/happyaes): its platform layer, its allocators, SHA-256 and HMAC, BLAKE2b, Argon2, CRC-32, the armor, the phrase normaliser with its Unicode tables, the key file, the container, the hardening, the test harness and the workflows come from there; ChaCha20 and the cipher of the formats are its own. It shares no code with HappyAES, as a library or otherwise. A fix in one does not reach the other by itself: it is copied by hand, in either direction. SHA-512 and HMAC-SHA-512 ([sha512.h](src/sha512.h), [sha512.cpp](src/sha512.cpp)), for formats 1.3.0 and 1.4.0, are a copy of those of SillyDES 5.3.7 (the repository avw1ein/sillydes, by the same author), with the header lines of this repository; the same holds for them.
- **Order of operations is security-relevant.** Encrypt-then-MAC, with the MAC verified before any decryption or unpadding. Header fields are untrusted until the tag is verified, and the KDF bytes decide what the phrase of whoever opens the file goes through, so they must be one of the two sets that encryption writes (`kdf_written`), checked before Argon2 runs. `kdf_ok` is the wider bound of the derivation code, which only the tests reach, with `KeyInput::any_kdf`.
- **Two versions.** [version.h](src/version.h) holds them. `PACKAGE_VERSION` is the program's version and changes with every release; the code uses it only in the usage banner (and the SBOM and the usage-text test read it), and the titles of the documents repeat it by hand. Each file format has a name and a magic there (`FORMAT_NAME_100` with `MAGIC_100`, `FORMAT_NAME_120` with `MAGIC_120`, `FORMAT_NAME_130` with `MAGIC_130`, `FORMAT_NAME_140` with `MAGIC_140`), named after the release that introduced it, and keeps that name in every later release that reads it. The program reads all four formats and writes format 1.4.0 alone, at the level that `level=` or `GROOVYCHACHA_LEVEL` names, or `DEFAULT_LEVEL` in [common.h](src/common.h), `medium`. The sealing of formats 1.3.0, 1.2.0 and 1.0.0 is in [seal_frozen.cpp](test/seal_frozen.cpp), which only the tests, the fuzzer and the constant-time checks link: no code of the program writes those formats.
- **The file formats are frozen.** Formats GroovyChaCha 1.0.0, 1.2.0, 1.3.0 and 1.4.0 are each defined by their magic, their name, which is hashed into the keys through the labels (`"GroovyChaCha N tweak"`, `"... mac"`, `"... pad"`, and `"... block"`, or in format 1.3.0 `"... block AB"` and `"... block C"`, or in format 1.4.0 `"... segment AB"` and `"... segment C"`) and written in the e-mail tags, the message of a tweak (in format 1.2.0 with the salt) or of a key of a block or a segment (in formats 1.3.0 and 1.4.0 with the salt, and the tweak key of the salt and the three nonces, in format 1.4.0 with n), which half of an output is which key, in format 1.4.0 the byte n with its place in the header, its range from 0 to 16 and the segments of 2^n blocks, the lengths of salt, nonces, block, header and tag, the number of keys of a key file, the meaning of the four KDF bytes and the two sets that are accepted, the cipher, the key derivation, the padding, what the MAC covers, the e-mail encoding, and the canonical form of a phrase with its Unicode tables (section 7.1). Changing any of them makes the existing files of that format unreadable. A change to anything in that list is a new format with a name and a magic of its own, added next to the others, which stay readable. Which values of n the levels write is not in the list: a level that writes another n from 0 to 16 writes files that every release of format 1.4.0 reads. The steps are in the appendix of the skill make-release ([.github/skills/make-release/SKILL.md](.github/skills/make-release/SKILL.md)).
- **Format fixtures.** `hello.gcha` and the files in [test/format-1.0.0/](test/format-1.0.0/) are files of format 1.0.0, the files in [test/format-1.2.0/](test/format-1.2.0/) files of format 1.2.0, the files in [test/format-1.3.0/](test/format-1.3.0/) files of format 1.3.0, and the files in [test/format-1.4.0/](test/format-1.4.0/) files of format 1.4.0 (each a key file, `sample.key` or for formats 1.3.0 and 1.4.0 `sample512.key`, the ASCII phrase and the non-ASCII phrase with Argon2i, the ASCII phrase with Argon2id; in format 1.4.0 also the 300 blocks of `segments.txt` at n of 0, 1, 5 and 8), and `test_e2e` decrypts all of them. Never regenerate them: a release that fails that test has changed a format, whatever its notes say. The known answers of every format in `test_primitives` are the same kind of pin.
- **Text from outside.** A phrase goes through `canonical_phrase` and nowhere else into the KDF; a key file and an e-mail text go through `decode_text`. Data files never do: they are bytes. What the program writes as text has LF line endings. The sources are ASCII with LF line endings ([.gitattributes](.gitattributes) keeps a checkout from changing that, and the fixtures from being converted), which `test_e2e` checks, because the labels in them are hashed into the keys. `setlocale` is never called.
- **Unicode tables.** Never regenerate [unicode_tables.h](src/unicode_tables.h) from another Unicode version: every format uses these tables, and some phrases would give other keys. `test_primitives` fails on changed tables. Other tables are for a new format only, next to these.
- **Randomisation is mandatory.** The salt and the three nonces are drawn in `seal` only, and for the containers of the older formats that the tests make in `seal_frozen`. Do not add a deterministic mode or a caller-supplied salt or nonce, and do not run `chacha20_blocks` for a format with any key but the tweak of the block, or a key of its segment, and any counter but its number: every block is encrypted with a ChaCha20 key of its own, used for that block only (sections 4.2 and 5.3, and [ANALYSIS.md](ANALYSIS.md), the section on the tweak). The fresh salt gives every file a tweak key of its own, and so every block of every file a ChaCha20 key of its own; the nonce keeps two files apart whose salts are equal. Without the tweak ChaCha20 remains as it is normally used: a tweak used twice with two nonces leaves those blocks to ChaCha20 under one key and two nonces, its standard use, and a keystream block used twice leaves the XOR of the two plaintexts in the open, as a key and a nonce used twice do in any use of ChaCha20. In format 1.3.0 the same holds for the three keys of a block, each with the nonce of its stream, and in format 1.4.0 for the three keys of a segment, which serve its 2^n blocks at the counters that follow each other; the three nonces also enter the tweak key, so two files whose salts are equal still have keys of their own in every block or segment, and they must differ from each other (error 14).
- **Memory model.** Whole files are held in memory, in one buffer: `readfile` reads a regular file straight into a buffer of its size with unbuffered `read`, `seal` and `unseal` transform that buffer in place, and `writefile` writes it with unbuffered `write`. No second copy of the plaintext is made, in the heap or in stdio. `Buf` is a `std::vector` with `SecureAllocator`, which wipes every block before it is released, so a buffer that grows, shrinks or is destroyed leaves no copy; blocks of 64 KiB and more get their own mapping, excluded from core dumps. Argon2 allocates 2 GiB in phrase mode, after checking that the machine has it.
- **No global state** other than `errarg` and, in the platform layer, what a signal handler needs while the output is written or the phrase is typed; the ChaCha20 code keeps nothing between calls but the answer of the CPU to the question of AVX2 (section 5.2), which is the same for the whole run.
- **The documents say what is known now.** Every document (README.md, SECURITY.md, this file, TESTING.md, ANALYSIS.md, VISUALIZATION.md), every section of the changelog, every chapter of the book in [doc/book/](doc/book/) and every comment in the code gives the current figures and findings and says nothing about what an earlier text said: no "earlier revisions", "was given as", "is now", "no longer", "corrected", "superseded", "withdrawn", "reassessed", "contrary to" or "than stated", and no section that lists how the conclusions changed. When a figure or a finding changes, replace it in every place that names it, the sections of released versions in [CHANGELOG.md](CHANGELOG.md) included, so that the text reads as if it had always said so. The changelog says what a release contains and what it changes in the program and its files. Where a measurement comes from (which release, which tool, which machine) is a fact and stays, in the section of [ANALYSIS.md](ANALYSIS.md) that says where the figures come from. The cipher, the core and the scheme are never called "weak": a document states the figure or the comparison. The same rule is written down for AI assistants in [.github/copilot-instructions.md](.github/copilot-instructions.md); keep the two in step.
- **The book follows the documents.** The book says what these documents say, in an order for reading from start to end, and its text is a manuscript of its own ([doc/book/](doc/book/)). A change to a document is made in the chapter that holds that section as well: every section of a document has a label in the book, `doc/book/build.sh check` (the target `book_check`) lists the sections that changed and the label of each, and `doc/book/build.sh sync` records them as carried over. Then `doc/book/build.sh pdf` (the target `book`) builds the PDF to look at, and the chapters, `sources.tsv` and the figures are committed with the documents; the PDF is not committed. The book names no Markdown document and has no link to a file; its build stops on one. The same is written down for AI assistants in [.github/copilot-instructions.md](.github/copilot-instructions.md) and in [.github/skills/update-book/SKILL.md](.github/skills/update-book/SKILL.md), and for maintainers in [doc/README.md](doc/README.md).
- **Checks run locally first; workflows on Linux, macOS and Windows runners.** The local check list is in [TESTING.md](TESTING.md), section 1, and [tools/check_local.sh](tools/check_local.sh) runs all of it at once, as parallel as the threads and the free memory of the machine allow. There are five workflows, on Linux, macOS and Windows runners of both architectures, with pinned labels (`ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm`; the release builds, and the same builds in `build.yml`, on `ubuntu-22.04` and `ubuntu-22.04-arm`): [build.yml](.github/workflows/build.yml) on a push of a branch that changes more than documents, [constant-time.yml](.github/workflows/constant-time.yml) and [unicode.yml](.github/workflows/unicode.yml) on a push of a branch that changes the files they check, [book.yml](.github/workflows/book.yml) on a push of a branch that changes the documents, the manuscript of the book or the version, and [release.yml](.github/workflows/release.yml) on a pushed tag `vX.Y.Z`; all five also by hand, the release then as a dry run. A push of documents only (`*.md`, `doc/`, `.github/skills/`, `.claude/`, `LICENSE`) starts nothing but `book.yml`, and a tag starts only the release. `build.yml` and `constant-time.yml` leave a record when every job passed, named after the fingerprint of the code ([tools/ci_record.sh](tools/ci_record.sh): every file but the documents, `src/version.h` included); a later run for the same code, as after the merge of a branch that passed, skips its jobs, and the release publishes only code that `build.yml` passed. The repository variable `CI_MACOS` (unset: true) switches the macOS jobs of `build.yml`, `constant-time.yml` and `release.yml`, and the input `macos` of a run started by hand overrides it; a run without macOS leaves the record `build-nomacos` or `constant-time-nomacos`, and a release with macOS needs the record of a run with macOS. The repository variable `CI_BOOK` (unset: true) switches the book: `book.yml` checks that the book is in step with the documents and builds it, and the release builds it from the tagged commit, only when it is not `false`, and a run started by hand follows it too; a release always carries a book, without a new one that of the latest earlier release that has one ([doc/README.md](doc/README.md)). So code, the release commit included, goes to a branch first and to `main` by a merge after it passed. GitHub's macOS runners are slow and scarce, so a run waits longer for them. Windows code runs only on the Windows runners, and locally the preset `mingw-x86_64` compiles and links it; macOS code compiles and runs only on the macOS runners. Pushes and runs are handed to a runner monitor on a small model (the skill runner-driven-development, [.github/skills/runner-driven-development/SKILL.md](.github/skills/runner-driven-development/SKILL.md), and [.github/copilot-instructions.md](.github/copilot-instructions.md); keep the three in step). The repository is public, and only its owner can push, open issues or pull requests, or comment.
- **Constant time.** ChaCha20, the portable and the vector code, is additions, XORs and rotations by fixed amounts, and must stay free of key- or data-dependent memory addresses and branches. The same holds for SHA-256, SHA-512, HMAC, BLAKE2b, the key derivation (`derive_keys`, `derive_keys_130`), the ciphers with their tweaks and keys, `pad32`, `pad64`, `seal` and Argon2i. Secrets are compared with `ct_equal`, hexadecimal key digits are decoded without branches (`hex_digit` in `keys.cpp`), and `value_barrier` keeps the compiler from turning masks back into branches. The vector code stays in its two files; [chacha20_x86.cpp](src/chacha20_x86.cpp) is the only file compiled with `-mavx2` and includes no header of the program with inline functions (section 11.3). The canonical form of a phrase is computed in constant time as well (section 7.1). In `phrase_scan` and what it calls in [src/text.cpp](src/text.cpp), nothing that comes from the phrase is the condition of an `if`, a `?:`, an `&&` or an `||`, the bound of a loop or an index; there is no `/` and no `%` at all, also where both operands are public, because a compiler may make a division instruction of it (steps are halved with a shift, Hangul is divided by multiplication); a table is read from its first entry to its last; a mask that chooses between two 64-bit values is widened by a shift (`sel64`) and not narrowed to one bit, of which gcc makes a conditional jump; and a count is kept by subtracting a mask, not by adding one bit of it. `ct_valgrind` runs this code with a secret phrase, and `ct_branches` fails on a division instruction in it. [test/text_reference.cpp](test/text_reference.cpp) is the plain normaliser that the tests compare with; it changes only together with a new format. Out of scope by design: Argon2id (its second half pass addresses memory by data), and `unpad32` and `unpad64`, which run after authentication on a length that is public.
- **Secrets are wiped.** `KeyInput`, `KeyMaterial`, `KeyMaterial130`, `Sha256` (and so `Hmac256` and `GroovyChaChaCipher`, which also wipes its nonce and the head of the message of its tweaks), `Sha512` (and so `Hmac512` and `GroovyChaChaCipher512`, the cipher of formats 1.3.0 and 1.4.0, which also wipes its three nonces and the heads of the messages of its keys) and `Blake2b` zeroise their key material and HMAC pad states in their destructors with `wipe` (which is `explicit_bzero`, `memset_s` on macOS and `SecureZeroMemory` on Windows); the key-file parser, the phrase confirmation copy and the Argon2 intermediates (including the 2 GiB table) are wiped before they go out of scope. A destructor uses `wipe` and never a plain store, which the compiler drops for an object whose life ends there. The tweaks, the keys of the blocks and the keystream inside both `crypt`s, the ChaCha20 states inside the portable and the vector code, K inside `derive_keys`, `derive_keys_130` and `derive_keys_140` and the padding removed by `unpad32` and `unpad64` are wiped as well (section 12 has the list), and the data buffer wipes itself when `main` is done with it. The one buffer that holds the user's data is therefore the only place where plaintext exists, and only for as long as it is needed. Keep new code holding key material or plaintext inside one of these types, or wipe it explicitly.
- **Secrets are kept out of stdio and `std::string`.** The phrase is a `SecretBuf` (a vector with `LockedAllocator`: private pages, `mlock`ed best effort, excluded from dumps, wiped and unmapped when freed) read byte by byte with `read(2)` (on Windows with `ReadFile`, or `ReadConsoleW` into a locked buffer); the key file is read by `readsecretfile` into a `SecretBuf` as well. A `std::string` keeps short contents inside the object, where no allocator can wipe it, and `getchar` and `fopen` leave copies in library buffers, so none of them may hold a secret. [test/residue_core.cpp](test/residue_core.cpp), run by `test_e2e` through the scan binary `groovychacha_scan` (whose `exit_process` calls it) and, in a native dynamic build, preloaded into the real binary, searches the finished process for the phrase, the keys, what is derived from them and the plaintext, and the test fails if any is left.
- **Making a release.** A release is a version tag and a GitHub Release with five binaries (Linux x86-64 and arm64, static PIEs; macOS, one universal file for arm64 and x86-64, ad hoc signed with the hardened runtime; Windows x86-64 and arm64, built with MSVC and their runtime linked in), their SBOMs, the book and `SHA256SUMS`; four binaries and four SBOMs, without the macOS binary, when `CI_MACOS` is `false` at the tag, and the book of the latest earlier release, unchanged, when `CI_BOOK` is `false` at the tag; the notes then say so: on a branch, set `PACKAGE_VERSION`, the titles of the documents and a section of [CHANGELOG.md](CHANGELOG.md), which begins with a line on the file formats (unchanged, or which format is added), and bring the book in step with the documents (`doc/book/build.sh check`, `sync` and `pdf`); run the whole local check list of [TESTING.md](TESTING.md) section 1 (`tools/check_local.sh`) from a clean tree; push the branch, wait until [build.yml](.github/workflows/build.yml) has passed it (and `constant-time.yml` and `unicode.yml` when it started them), and merge it into `main`, whose run then skips the code that passed; then tag. A dry run of the release workflow is needed only when `release.yml` or a build command of the release changed: `build.yml` has the five release builds with the same commands. The tag runs [release.yml](.github/workflows/release.yml), which checks that `build.yml` passed the code of the tagged commit, builds the Linux binaries with `-DGROOVYCHACHA_STATIC=ON`, the macOS binary with the preset `universal` and the Windows binaries with MSVC natively on their runners, runs the tests on them, opens the files of every binary with every other, makes the SBOMs with [tools/gen_sbom.sh](tools/gen_sbom.sh), attests the build provenance and the SBOM of each binary, builds the book from the tagged commit and attests it (or carries the earlier book, after checking its attestation), and publishes the release. The skill make-release ([.github/skills/make-release/SKILL.md](.github/skills/make-release/SKILL.md)) has the commands and what to do when something fails; keep the two in step. Never move or reuse a published tag.

## 11. Platforms

### 11.1 Decisions that stay

| Topic | Decision |
|---|---|
| Build system | CMake only (3.16; the presets need 3.21). C++11, extensions off, 64-bit only (`static_assert(sizeof(void *) == 8)`), `-O2` and no `-DNDEBUG` |
| Targets | Linux on x86-64 and arm64 with GCC or Clang, macOS 11 or later on arm64 and x86-64 with Apple clang (one universal file for both, as released, or one architecture), and Windows on x86-64 and arm64 with MSVC (MinGW-w64 GCC also builds it). [common.h](src/common.h) stops the compilation for any other system or architecture, and [CMakeLists.txt](CMakeLists.txt) stops the configuration; the one exception is the s390x test build (`GROOVYCHACHA_BIG_ENDIAN_TEST`), which is not a target of a release |
| How arm64 is built | Linux: cross-built on x86-64 with the preset `arm64` and tested under QEMU user mode, or built natively on an arm64 Linux machine with the preset `ci`. Windows: natively on the `windows-11-arm` runner |
| How macOS is built | With Apple clang on the macOS runners (`macos-26` arm64, `macos-15-intel`), the preset `universal` (and `ci` for the sanitizers), where it runs; the local machine has no macOS SDK, so nothing of it is compiled there |
| How Windows is built | With MSVC on the Windows runners (x86-64 and arm64), where it runs; locally the preset `mingw-x86_64` compiles and links the Windows code with MinGW-w64, and nothing of it runs |
| Operating system code | Only in [platform.h](src/platform.h) with [platform_posix.cpp](src/platform_posix.cpp) (Linux, macOS; what differs on macOS is marked `__APPLE__`) or [platform_win32.cpp](src/platform_win32.cpp) (Windows). No other source file includes an OS header or stdio for a secret; every message goes through `write_message` |
| Text | UTF-8 inside the program: phrase, file names, messages. The program never calls `setlocale`, so `tolower`, `strtoull` and `snprintf` behave the same everywhere |
| Data | Bytes. Plaintext and the binary container are never translated: a CR LF text file decrypts to the same CR LF file |
| Text the program writes | The armor, with LF only (equal containers give equal text) |
| Text the program reads | Key file, armor and phrase are accepted with every line ending and in the common encodings (sections 6.3, 6.2 and 7) |
| File names | Never normalised: Linux passes the bytes to the kernel, macOS and Windows hand the name to the system as given |
| Phrase | One canonical form, part of the file format (section 7.1). Anything that changes the bytes of a phrase is a format change |
| File formats | 1.4.0, 1.3.0, 1.2.0 and 1.0.0, byte-identical on every system and architecture, big-endian s390x included. `test/format-*/*` and `hello.gcha` must decrypt with every build, and the files of each build must open with every other ([TESTING.md](TESTING.md), section 6) |
| ChaCha20 | One portable implementation on every architecture. Next to it the vector code, in a build that has it (`GROOVYCHACHA_SIMD`, ON by default) and on a CPU that can run it: AVX2 on x86-64 where `cpu_has_avx2` says so, NEON on every arm64 CPU. Which one runs is decided when the program runs, once, at the first call of `chacha20_blocks`; both give the same bytes, so a file does not depend on it |
| Where it is verified | On the local machine first: Linux x86-64 natively, Linux arm64 and s390x under QEMU user mode, the Windows code compiled and linked with MinGW-w64. Then on the runners: Linux, macOS and Windows natively on both architectures, on every push of code to a branch (`build.yml`) and for a release ([TESTING.md](TESTING.md)) |
| KDF side channel | Argon2i, what a phrase goes through when nothing asks, addresses its memory independently of the phrase. Argon2id (`argon2id`) takes about a quarter of the time, and its data-dependent addressing is documented ([ANALYSIS.md](ANALYSIS.md), the section on the phrase) |

| `readable_by_others` | `stat`: a regular file with the read bit of the group or of others | as on Linux | false: the access control list is not examined |
### 11.2 What the platform layer does per system

| Function | Linux ([platform_posix.cpp](src/platform_posix.cpp)) | macOS ([platform_posix.cpp](src/platform_posix.cpp), `__APPLE__`) | Windows ([platform_win32.cpp](src/platform_win32.cpp)) |
|---|---|---|---|
| `secure_zero` (backs `wipe`) | `explicit_bzero` | `memset_s` | `SecureZeroMemory` |
| `os_random` | `getrandom`, repeated until all bytes are there | `getentropy`, 256 bytes a call, repeated until all bytes are there | `BCryptGenRandom` (the system preferred generator) |
| Files | POSIX, `O_CLOEXEC`; input: a directory is refused, a regular file reports its size; output through a file without a name in the target's directory (`O_TMPFILE`, mode 0600), which `close_file` flushes to the disk (`fsync`; a failure is error 2, but for `EINVAL`, the answer of a file system that cannot flush) and then gives the name `.groovychacha.tmp.XXXXXX` (`linkat` through `/proc/self/fd`, or with `AT_EMPTY_PATH`), and which `commit_output` makes the target (`rename`, then `fsync` of the directory, best effort), so that a process that is ended while it writes, by SIGKILL as well, leaves no file; where `O_TMPFILE` or `/proc` is not there, through `mkstemp` of that name and `rename`; a symbolic link is refused (`O_NOFOLLOW`), a target that is no regular file is opened directly only when it is a device (`/dev/null`) or a FIFO that belongs to the caller or to root (looked at with `lstat` before the open, which waits for a reader, and with `fstat` after it); while the temporary file has its name, a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGXFSZ and SIGXCPU removes it and lets the signal take its default action (a signal that is ignored or caught already is left alone) | as on Linux, but there are no files without a name: the output goes through `mkstemp` of the name `.groovychacha.tmp.XXXXXX` and `rename` from the start, with the same flush (`F_FULLFSYNC`, or `fsync` where the file system does not have it) and the same signal handler | `CreateFileW`, binary; output through a random name in the target's folder (`CREATE_NEW`) and `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, after `FlushFileBuffers` in `close_file`; from its creation until `close_file` the temporary file carries the mark that deletes it with its last handle (`SetFileInformationByHandle`, `FileDispositionInfo`), so that the system removes it when the process is ended while it writes; a link is refused by looking at the handle (`FILE_FLAG_OPEN_REPARSE_POINT`), a console or pipe is opened directly; a new file inherits the access list of its folder |
| `same_file` | `stat` of both names: `st_dev` and `st_ino` | as on Linux | `GetFileInformationByHandle`: volume serial and file index |
| `cpu_has_avx2` | x86-64: CPUID leaf 1, ECX bits 27 (OSXSAVE) and 28 (AVX), bits 1 and 2 of XCR0 (read with `xgetbv`), so that the system saves the 256-bit registers, and CPUID leaf 7, EBX bit 5 (AVX2) (`__get_cpuid`, `__get_cpuid_count`). arm64: false | as on Linux (Intel Macs); arm64: false | x86-64: `IsProcessorFeaturePresent(40)`, `PF_AVX2_INSTRUCTIONS_AVAILABLE`, which Windows sets only when the CPU has AVX2 and the system saves the 256-bit registers. arm64: false |
| `available_memory` | `MemAvailable` of `/proc/meminfo` (or `_SC_AVPHYS_PAGES`), what `memory.max` leaves above `memory.current` in every cgroup (v2) from the process's own up to the root, and the `RLIMIT_AS` and `RLIMIT_DATA` limits; the smallest of them | the free, inactive and purgeable pages (`host_statistics64`) times the page size (`host_page_size`), and the `RLIMIT_AS` and `RLIMIT_DATA` limits; the smallest of them | the smaller of free physical memory, the free commit limit and the memory limit of the job object the process is in |
| `harden_process` | arm64: DIT on where `HWCAP` bit 24 says the CPU has it; `RLIMIT_CORE` 0; `PR_SET_DUMPABLE` 0 | arm64: DIT on where `sysctl hw.optional.arm.FEAT_DIT` says the CPU has it; `RLIMIT_CORE` 0; `ptrace(PT_DENY_ATTACH)` | a restrictive access list on the own process and its main thread, four mitigation policies, no crash dialog; arm64: DIT on by trying the instruction (section 11.3) |
| `exit_process` | `_exit`; in the scan build `residue_scan_at_exit` first | as on Linux | `TerminateProcess` of the own process; in the scan build `residue_scan_at_exit` first |
| `secure_alloc`, `secure_free` | `malloc` below 64 KiB, an anonymous private mapping with `MADV_DONTDUMP` from 64 KiB on; the whole block wiped before `free` or `munmap` | as on Linux, without `MADV_DONTDUMP` (macOS has none; no core file is written) | `malloc` below 64 KiB, `VirtualAlloc` from 64 KiB on, registered with Windows Error Reporting as excluded from dumps (`WerRegisterExcludedMemoryBlock`); wiped before it is released |
| `locked_alloc`, `locked_free` | whole pages of an anonymous private mapping with `MADV_DONTDUMP`, `mlock` best effort; wiped, unlocked and unmapped | as on Linux, without `MADV_DONTDUMP` | whole pages of `VirtualAlloc`, `VirtualLock` best effort after raising the working set; wiped, unlocked and released |
| `lock_memory` | `mlock` of the pages, undone if it fails | as on Linux | `VirtualLock` of the pages, with the working set raised first |
| `secret_map` | `memfd_secret` (Linux 5.14 and later; system call 447 where the headers lack it) for 1 MiB and more, when `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK` allows the size; every page touched once under a SIGBUS handler, so that a refusal shows there; null otherwise | null: macOS has no such mapping | null: Windows has no such mapping |
| `lock_required`, `argon2i_requested`, `argon2id_requested` | `getenv` of `GROOVYCHACHA_REQUIRE_LOCK`, `GROOVYCHACHA_ARGON2I`, `GROOVYCHACHA_ARGON2ID`; true for exactly `1` | as on Linux | `GetEnvironmentVariableW` of the same names; true for exactly `1` |
| `lock_stack`, `scrub_stack` | an `alloca` window of 256 KiB (a quarter of `RLIMIT_STACK` when that is smaller, halved down to four pages when the lock fails), locked below the frame of `main`, and wiped before the process ends | as on Linux | `_alloca`, the same window; the stack base comes from `VirtualQuery` |
| `read_secret_line` | `termios` without echo (restored by a destructor, and by a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP that also flushes the typed input; echo goes off again after SIGCONT; a signal that is ignored or caught already is left alone), `read(2)` to LF or end of input, of which 16002 bytes at most are kept; nothing is read when the echo cannot be switched off | as on Linux | console: no echo (nothing is read when `SetConsoleMode` refuses), `ReadConsoleW` into a locked, wiped buffer of as many code units as bytes are kept, UTF-16 to UTF-8 by `utf16_to_utf8` (constant time; an unpaired surrogate is refused by `canonical_phrase`), a line that starts with Ctrl+Z is the end of the input; pipe or file: `ReadFile`, bytes as they are, 16002 at most kept |
| Arguments | the bytes of `argv` | as on Linux | `wmain` (MinGW: `-municode`), converted to UTF-8; an unpaired surrogate is error 4 |
| `write_message` | bytes to stdout and stderr | as on Linux | `WriteConsoleW` when the handle is a console, UTF-8 bytes when redirected |

### 11.3 Facts and pitfalls

The code keeps to these facts.

**Every system.** `long` is 64 bits on Linux and macOS and 32 bits on Windows, so text is parsed with `strtoull` and `strtoll` and counts are `uint64_t` with `PRIu64`, and a count of the armor does not depend on the size of `long`. Sizes computed from the size of a file go through `checked_add` and `checked_mul`. A static build (`-DGROOVYCHACHA_STATIC=ON`) links with `-static-pie`: CMake puts `-pie` after the link options, and `-pie` after `-static-pie` makes a dynamic executable, so the flag is passed with the libraries; only `groovychacha` and `groovychacha_scan` are static (Valgrind and the preloaded residue scan need the dynamic loader, so the test programs stay dynamic and the preload scan is left out of a static build); the `hardening` test checks that a static build has no interpreter and needs no library, and the SBOM lists the static archives that went in.

**The vector code.** The vector code of ChaCha20 is one file for an architecture, [chacha20_x86.cpp](src/chacha20_x86.cpp) (AVX2) and [chacha20_arm.cpp](src/chacha20_arm.cpp) (NEON). AVX2 is not in the x86-64 baseline, so its compiler flag is set on `chacha20_x86.cpp` only, so that no other code of the program can come to hold an instruction that a CPU may lack. NEON is in every arm64 CPU, and `chacha20_arm.cpp` needs no flag. The flags, from [CMakeLists.txt](CMakeLists.txt):

| File | GCC and Clang (Linux, MinGW) | Apple clang (macOS) | MSVC |
|---|---|---|---|
| `chacha20_x86.cpp` | `-mavx2` | `-Xarch_x86_64 -mavx2`: in a universal build the flag goes to the x86-64 half only | none: the intrinsics need no flag |
| `chacha20_arm.cpp` | none: NEON is in the arm64 baseline | none | none |

A file compiled with `-mavx2` must not include a header of the program with inline functions. An inline function is compiled in every file that uses it, here with AVX2 instructions, and the linker keeps one of the copies for every caller; if it keeps the one from `chacha20_x86.cpp`, code outside the vector code holds AVX2 instructions and fails on a CPU without AVX2. So `chacha20_x86.cpp` includes [chacha20_simd.h](src/chacha20_simd.h) and the headers of the compiler only and declares `wipe` itself, and `chacha20_arm.cpp` does the same.

`chacha20.cpp` gets the definition `GROOVYCHACHA_SIMD` and then calls the AVX2 code only when `cpu_has_avx2()` (section 11.2) says that the CPU has AVX2; the NEON code runs on every arm64 CPU. Where the vector code runs, the portable code runs only for the blocks left over after the full groups and where a test asks for it, so `-DGROOVYCHACHA_SIMD=OFF` is the build that runs the whole suite on the portable code, and the unit tests run the portable code next to the vector code in every build ([TESTING.md](TESTING.md), section 1).

CMake asks the compiler which architecture it targets (`__x86_64__` or `_M_X64`, `__aarch64__` or `_M_ARM64`) and not `CMAKE_SYSTEM_PROCESSOR`, which names the machine of the build. A universal macOS build compiles every file for both architectures, so it gets both files of the vector code; each is empty for the architecture that is not its own. The Windows arm64 code runs only on its runner.

**x86-64.** `-fcf-protection=full` puts IBT and shadow stack markers in the GNU property note, which the `hardening` test requires. `__get_cpuid` and `__get_cpuid_count` of `<cpuid.h>` ask for leaves 1 and 7, and `xgetbv` reads XCR0 (section 11.2).

**arm64.**
- Linux: the GNU property note carries the BTI marker only if every input has it, and a CPU with BTI stops a program with the marker at the first indirect branch into code without landing pads. So arm64 never links with `-z force-bti`: a static build with a C library built without BTI (Ubuntu 22.04 and 24.04, the release runners) has no marker. `harden.cmake` links a small probe program as the program is linked and sets `GROOVYCHACHA_BTI` to whether it gets the marker; the `hardening` test requires the marker exactly when `GROOVYCHACHA_BTI` is ON, and `bti` landing pads and `paciasp` in the code always (`-mbranch-protection=standard`). It reads the code with the objdump of the target (`aarch64-linux-gnu-objdump` in a cross build).
- DIT (ARMv8.4) is switched on with `msr dit, #1`, written as the number `0xd503415f` because older assemblers do not know the name; without the feature the instruction is undefined, so on Linux `HWCAP` bit 24 is asked first, and on macOS `sysctl hw.optional.arm.FEAT_DIT`. The program has one thread and never clears the bit. Windows has no feature bit for DIT, does not let a program read the ID register, and its registry copy of that register says "absent" on the runner's virtual machine while the CPU has it; so `enable_dit` in `platform_win32.cpp` tries the instruction (`__emit`, MSVC arm64 only) under SEH and ignores an illegal-instruction exception. `test_primitives` reads the bit back (`_ReadStatusReg`); with `GROOVYCHACHA_EXPECT_DIT=1`, which the jobs on `windows-11-arm` set, a bit that is not set fails.
- Page sizes other than 4 KiB occur on arm64 kernels; the platform layer asks `sysconf(_SC_PAGESIZE)` and rounds every mapping, lock and stack window to it.

**macOS.**
- `RLIMIT_AS` and `RLIMIT_DATA` cannot be lowered below the mapped address space (`EINVAL`), so error 7 under a limit cannot be tested there. `available_memory()` is an estimate, and a loaded Mac can get a false error 7 (a decision: the check stays strict).
- There are no files without a name (`O_TMPFILE`) and no `/proc`: the output carries its temporary name from the start, which `kill -9` leaves behind. There is no seccomp filter, so the test of a kill at the moment the program starts to write is skipped.
- The program is signed after the link (`codesign --force --options runtime`, ad hoc unless `GROOVYCHACHA_CODESIGN_IDENTITY` names one, which adds `--timestamp`) and with no entitlements, so no `get-task-allow`. `otool` and `nm` look at the slice of the host in a universal file unless `-arch all` is given; the `hardening` test passes it.
- Fortify level is 2; PIE and a stack that is not executable are the default of Mach-O. The Linux-only flags (`-fstack-clash-protection`, `-fcf-protection`, `-mbranch-protection`, the `-z` options) are set on Linux only.
- `memset_s` needs `__STDC_WANT_LIB_EXT1__` before the first header; `getentropy` gives at most 256 bytes a call.
- A universal build is the preset `universal` (`arm64;x86_64`, deployment target 11.0); each runner type runs its own slice natively, and the release interop opens the files on both.
- The runners refuse every debugger, so that `PT_DENY_ATTACH` keeps one out cannot be observed there.

**Windows.**
- Link `bcrypt` and `advapi32` (and `psapi` for the tests that read the working set); MSVC and MinGW link the C and C++ runtime statically (`/MT`, `-static`), so no DLL travels with the program.
- Functions that older systems lack (`CreatePseudoConsole`, `SetProcessMitigationPolicy`, `WerRegisterExcludedMemoryBlock`) are looked up at run time; the pointer is made with `memcpy` from the `FARPROC`, which keeps MSVC (C4054) and gcc (`-Wcast-function-type`) quiet.
- `VirtualLock` is limited by the minimum working set: on `ERROR_WORKING_SET_QUOTA` the minimum and maximum are raised by the size plus 256 KiB (`SetProcessWorkingSetSize`, allowed for a user, commits nothing) and the lock is tried again. The arena is `VirtualAlloc(MEM_COMMIT)`: a failed commit is `bad_alloc`, error 7.
- A job object with a process memory limit is how `RLIMIT_AS` is imitated, in the test harness (assigned while the child is suspended) and in `available_memory`.
- The stack base comes from `VirtualQuery` (`AllocationBase`): `GetCurrentThreadStackLimits` is not declared by the MinGW headers. The x64 home space of the callees (32 bytes) lives in the frame of `scrub_stack` and is not wiped, which is why its test allows 80 bytes there.
- The runner's token has SeDebugPrivilege enabled, which bypasses the access list of the process: a check of it must disable the privilege in the checking process first.
- MSVC `/W4` reports conversions (`int` to `char`, `uint32_t` to `uint8_t`) that gcc and clang do not; `sscanf` and `getenv` need `_CRT_SECURE_NO_WARNINGS` in the test code.
- MSYS2's MINGW64 is deprecated: the `windows-mingw` job of `build.yml` uses UCRT64.
- Windows PowerShell 5.1 and `cmd.exe` change a piped phrase before the program sees it ([README](README.md), [TESTING.md](TESTING.md) section 4).

**Big endian.** The program reads and writes every format byte by byte, so it does not depend on the byte order of the CPU. The s390x test build (`GROOVYCHACHA_BIG_ENDIAN_TEST`, the preset `s390x`, cross-built with [cmake/s390x-linux-gnu.cmake](cmake/s390x-linux-gnu.cmake)) shows it: under QEMU the unit tests pass and the files of the s390x and x86-64 builds open with both. It has the portable ChaCha20 only (`GROOVYCHACHA_SIMD` is forced OFF), no hardening test, and no end-to-end test (QEMU sets no address-space limit on a child, and the residue scan looks for the little-endian form of some marks).

**The cross build and QEMU.** [cmake/aarch64-linux-gnu.cmake](cmake/aarch64-linux-gnu.cmake) uses the cross compiler of the distribution (Debian and Ubuntu: `g++-aarch64-linux-gnu`, which brings its C library in `/usr/aarch64-linux-gnu`) and sets `qemu-aarch64 -L /usr/aarch64-linux-gnu` as the emulator through which CTest starts the test programs. The programs that `test_e2e` starts in turn (`groovychacha`, `groovychacha_scan`, the shell of a control) go through the kernel's `binfmt_misc` entry for arm64 (`qemu-user-binfmt`), which finds the C library through `QEMU_LD_PREFIX`, set by the test preset `arm64`. Under QEMU user mode:
- the address-space limit of a child is not enforced, so `test_e2e` runs with `--no-address-limit` and "error 7 with too little memory" is skipped;
- the preloaded residue scanner is shown a shell of the build machine as its control, so it is left out of a cross build, and only the scan binary scans;
- Valgrind does not run, so `ct_valgrind` is not built, and timings mean nothing, so `ct_timing` is not run: on arm64 both need a native arm64 machine, such as the arm64 runners of `constant-time.yml`;
- `memfd_secret` is not available, and `test_primitives` says that `secret_map` is skipped;
- what the CPU reports through `HWCAP` is what QEMU emulates, so DIT and the NEON code run as the emulated CPU has them, not as a real one does.

## 12. Memory, process and build hardening

How the program keeps secrets from leaving the process, and how that is checked. What it does for a user is in the [README](README.md); the threat model is in [SECURITY.md](SECURITY.md).

**Containers.** `Buf` is `std::vector<uint8_t, SecureAllocator>`: it wipes the whole block on release, and blocks of 64 KiB and more get their own mapping (excluded from dumps). `SecretBuf` uses `LockedAllocator`: private pages, locked best effort, excluded from dumps, wiped and unmapped on release; it holds the phrase, the key file text, the Argon2 input and output, and the cells of the normaliser. Neither is a `std::string`, whose short-string buffer lives inside the object and cannot be wiped. The Argon2 table is a `memfd_secret` mapping where the kernel and the lock limit allow it, otherwise a `secure_alloc` mapping that is locked when the limit allows it and then zeroed; it is wiped and unmapped on every way out.

**Errors unwind.** `errorexit` reports and throws `ExitError{code}`; `main` runs everything in one `try` and passes the code to `exit_process` (`bad_alloc` is error 7). Never call `exit` on an error path: it skips the destructors that wipe keys, cipher state and data. Only `main` and the tests catch `ExitError`.

**No stdio for secrets.** The phrase is read straight into a `SecretBuf` and the key file through the same wiped buffer; no library buffer keeps a copy. `decode_text` works in place for the same reason.

**The stack.** `lock_stack` touches and locks a 256 KiB window below `main` (halved down to four pages when the lock limit is small), which covers every local of the program (keys, the tweaks and the keystream of a batch of eight blocks, 768 bytes, the ChaCha20 states, the HMAC pad states, the hash blocks, the Argon2 blocks), and is never unlocked. `scrub_stack` wipes the same window before `main` returns, because which temporaries and spilled registers a compiler leaves behind cannot be audited from the source. `run` is `noinline`, so its frame and those it calls lie in that window. Then `exit_process` ends the process with `_exit`: the vector registers can still hold plaintext (glibc copies through them) and exit-time code, such as the dynamic linker's resolver for a lazily bound symbol, would save them on the stack after the wipe. A change near `scrub_stack` is followed by the residue test, several times ([TESTING.md](TESTING.md), section 3).

**The secrets of a container.** What exists for one container, and where it ends:

| Secret | Held in | Wiped by |
|---|---|---|
| K: the 32 or 64 bytes of the key file, or of Argon2 for a phrase | `KeyInput::key`; a local of `derive_keys`, `derive_keys_130` or `derive_keys_140`; the `SecretBuf` that `argon2` returns | `~KeyInput`; `wipe` before the derivation returns; `wipe` and the allocator of the `SecretBuf` |
| The phrase, its line and its cells | `KeyInput::phrase` and the buffers of `read_secret_line`, `getphrase` and `phrase_scan` | their `LockedAllocator` |
| The Argon2 table, its initial hash and its blocks | `Arena`, locals of `argon2` and `compress` | `secure_free` (2 GiB), `wipe` of every intermediate |
| The tweak key, the MAC key, the mask of the length byte | `KeyMaterial`, or `KeyMaterial130` in formats 1.3.0 and 1.4.0; the HMAC output of the derivation that is not kept | `~KeyMaterial` and `~KeyMaterial130`, every member with `wipe`; `wipe` before the derivation returns |
| The HMAC states keyed with K, with the tweak key and with the MAC key | `Hmac256`, two `Sha256` each, or `Hmac512`, two `Sha512` each, and the copies that `mac` makes | `~Sha256` and `~Sha512`; `Sha256::block` wipes its message schedule |
| The tweaks of a batch of up to eight blocks (their ChaCha20 keys) and their keystream blocks | locals of `GroovyChaChaCipher::crypt` | `wipe` before the function returns |
| The keys of the segments of a batch of up to eight blocks (keys of blocks in format 1.3.0), the outputs that hold keys A and B and key C of a segment, and the keystream blocks | locals of `GroovyChaChaCipher512::crypt` | `wipe` before the function returns |
| The ChaCha20 state with the key in it, the round state, and in the vector code the words of every lane | locals of the portable `block` in `chacha20.cpp`, of `chacha20_avx2` and of `chacha20_neon` | `wipe` before the function returns |
| The padding that `unpad32` or `unpad64` removes; the stale tail and the tag after decryption | the data buffer | `wipe` in `unpad32`, `unpad64` and `strip` of `unseal` |

`test_primitives` checks what the destructors of `GroovyChaChaCipher`, `GroovyChaChaCipher130`, `GroovyChaChaCipher140`, `KeyMaterial` and `KeyMaterial130` leave: two objects made with different keys (and for the cipher different nonces and, in formats 1.4.0, 1.3.0 and 1.2.0, salts) must be the same bytes afterwards, in every format. The residue scan looks for these values in the finished process ([TESTING.md](TESTING.md), section 3).

**Best effort, silent.** Locking limits differ by distribution and by account. Every hardening call may fail and is then ignored; the tests skip below a limit. What cannot be locked (the data buffer, the 2 GiB table without a large limit or `memfd_secret`) can be swapped (`requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` makes the table an error, level 15): encrypted swap is the remedy, and hibernation writes all of RAM, locked or not.

**Process hardening.** On Linux `harden_process` sets `RLIMIT_CORE` to 0 and clears the dumpable flag (`PR_SET_DUMPABLE`), so no core file is written and a debugger or another process of the same user cannot attach or read the memory through `/proc`. On macOS it sets `RLIMIT_CORE` to 0 and calls `ptrace(PT_DENY_ATTACH)`, and the program is signed with the hardened runtime and without `get-task-allow`, which refuses a debugger and injected libraries. On Windows it replaces the access lists of the process and of its main thread by one entry that gives the owner only `PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_TERMINATE` and `SYNCHRONIZE` (thread: the matching thread rights), plus an OWNER RIGHTS entry that grants `READ_CONTROL` only (so a debugger or dump tool of the same user cannot read it, and the owner cannot rewrite the list), sets the mitigation policies for dynamic code, extension points (AppInit DLLs, global hooks), remote images and child processes, and switches off the crash dialog; secret blocks are registered with Windows Error Reporting as excluded from dumps. The strict handle check is left out on purpose: the program is single-threaded and closes each handle once, so the gain is small and a crash is worse than a failed call. On arm64 CPUs that have it, the data-independent timing mode (DIT) is switched on (section 11.3). Root, a process with `CAP_SYS_PTRACE`, an administrator and the debug privilege are not stopped; this is a mitigation, not a boundary. `test_primitives` reads the settings back from the system.

**Build hardening** ([cmake/harden.cmake](cmake/harden.cmake); every GCC and Clang flag is tried first and left out if the compiler does not know it; `GROOVYCHACHA_HARDEN=OFF` turns it off). Linux: `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full` (x86-64: IBT and shadow stack) or `-mbranch-protection=standard` (arm64: PAC, and the BTI marker where every input has it; never `-z force-bti`), `-D_FORTIFY_SOURCE=3` (not in Debug, not with the sanitizers), PIE, `-z relro -z now -z noexecstack`; with `GROOVYCHACHA_STATIC=ON` a static PIE. MSVC: `/GS /sdl /guard:cf /Qspectre`, `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /DEPENDENTLOADFLAG:0x800`, and `/CETCOMPAT` on x86-64. macOS (Apple clang): `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2` (not in Debug, not with the sanitizers), PIE and a stack that is not executable by default, and the signature with the hardened runtime (`GROOVYCHACHA_CODESIGN`). MinGW: `-fstack-protector-strong`, `--dynamicbase --nxcompat --high-entropy-va`. The `hardening` test reads the finished binary ([cmake/check_hardening.cmake](cmake/check_hardening.cmake)): an ELF PIE, a stack that is not executable, `GNU_RELRO`, `BIND_NOW`, `__stack_chk_fail`, the IBT and SHSTK markers (x86-64) or `bti` and `paciasp` in the code and the BTI marker exactly when the toolchain gives it (arm64), and for a static build no interpreter and no needed library; a PE image with ASLR, high-entropy ASLR, DEP and, built with MSVC, control flow guard; a Mach-O file whose every architecture is a PIE with `___stack_chk_fail`, with the architectures asked for, and with a valid signature that carries the hardened runtime and no `get-task-allow`. So a flag that is passed but does nothing fails.

**Constant time.** `value_barrier` (an empty `asm` that GCC and Clang cannot see through, a volatile read with MSVC) keeps the compiler from turning masks into branches in `ct_equal` (the MAC compare), the key file's hexadecimal decoding (`hex_digit`, branch-free, tested for every byte value) and the masks of the phrase normaliser. ChaCha20, in the portable and in the vector code, is additions, XORs and rotations by fixed amounts: no memory address or branch depends on key or data. SHA-256, HMAC, BLAKE2b, the key derivation, the cipher with its tweaks, `pad32` and `seal` work on secrets without a branch or an address that depends on them. The canonical form of a phrase is made with full scans of the Unicode tables, masks and a sort whose comparisons are fixed (section 7.1), and so is the UTF-8 of a line of a Windows console (`utf16_to_utf8`). Argon2i addresses its memory independently of the phrase; Argon2id is not constant-time, by design, and neither is `unpad32`, which runs after authentication on a public length. On arm64 `harden_process` switches on the data-independent timing mode (DIT) where the CPU has it: on Linux when `HWCAP` bit 24 says so, on macOS when `sysctl hw.optional.arm.FEAT_DIT` says so, on Windows by trying the instruction (section 11.3). Verified with Valgrind, a branch report and a timing test ([TESTING.md](TESTING.md), section 5): measured, not proved.
