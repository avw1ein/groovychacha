# Structure of the program {#ch:structure}

## Overview {#sec:st-1}

GroovyChaCha is a single-process command line tool written in C++11 for Linux, macOS and Windows on x86-64 and on arm64, with no third-party dependencies. Everything that needs the operating system is in one platform layer ([@sec:st-2; @sec:st-11]). It reads one input file completely into memory, transforms it, and writes one output file. There is no daemon, network access, or persistent state.

The program writes file format GroovyChaCha 1.4.0, and reads it and the formats before it, GroovyChaCha 1.3.0, GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, each named after the release that introduced it. Formats 1.2.0 and 1.0.0 are one layer of ChaCha20 on a block of 256 bits, with a secret 256-bit tweak for every block that is the ChaCha20 key of that block, a random salt and nonce, HMAC-SHA-256 for the key derivation, the tweaks and the tag, and Argon2 for a phrase. They differ in the name in their labels and tag lines, in their magic, and in the message of a tweak, which in format 1.2.0 also holds the salt of the file ([@sec:st-5-1; @sec:st-5-3]). The key K of a file of these formats is 256 bits: four lines of a key file, or 32 bytes of Argon2 output. Format 1.3.0 has blocks of 512 bits, each XORed with three whole ChaCha20 keystream blocks under three secret 256-bit keys of the block, a random salt of 32 bytes and three random nonces, one for each stream, HMAC-SHA-512 for the key derivation, the keys of the blocks and the tag, and Argon2 for a phrase. Its key K is 512 bits: eight lines of a key file, or 64 bytes of Argon2 output ([@sec:st-5-1; to @sec:st-5-4]). Format 1.4.0 is format 1.3.0 with three keys for every *segment* of 2^n blocks in the place of three for every block, with n a byte of its header and of the message of its tweak key: the program writes n = 8, 5 or 0, the *levels* `medium` (the default), `high` and `max`, and reads any n from 0 to 16. The program writes format 1.4.0 alone; the sealing of the other formats is in the tests, in `test/seal_frozen.cpp` (@sec:st-10).

```
groovychacha act=e|d|em|dm in=FILE out=FILE key=KEYFILE | phrase [level=medium|high|max] [argon2i|argon2id] [requirelock]
```

| `act=` | Meaning | Steps |
|---|---|---|
| `e` | Encrypt, binary output | read, `seal`, write |
| `d` | Decrypt, binary input | read, `unseal`, write |
| `em` | Encrypt, e-mail text output | read, `seal`, `high2low`, write |
| `dm` | Decrypt, e-mail text input | read, `low2high`, `unseal`, write |

The code is split into small units, each with one job. Source files are in `src/`; the build is described in `CMakeLists.txt` and `CMakePresets.json`.

| Unit | Files | Responsibility |
|---|---|---|
| Entry point | `src/main.cpp` | Argument parsing, the choice of the level and of the phrase KDF, orchestration, `bad_alloc` handling |
| Platform | `src/platform.h`, `src/platform_posix.cpp` (Linux, macOS), `src/platform_win32.cpp` (Windows) | Everything that needs the operating system and nothing else does: file calls, the system random generator, the same-file test, available memory, whether an x86-64 CPU has AVX2 (`cpu_has_avx2`), the environment variables (`level_requested`, `argon2i_requested`, `argon2id_requested`, `lock_required`), process hardening, memory and stack locking, the back end of the wiping allocators, the secret mapping of the Argon2 table, messages, the phrase prompt without echo. No other file of the program includes an OS header |
| Common | `src/common.h`, `src/common.cpp` | `Buf` and `SecretBuf` with their wiping allocators, the formats (`Format`, `format_info`, `format_of_magic`), the levels (`LEVEL_MEDIUM`, `LEVEL_HIGH`, `LEVEL_MAX`, `DEFAULT_LEVEL`, `level_of_name`), the lengths of the container, the KDF parameter sets (`ARGON2I_KDF`, `ARGON2ID_KDF`, `DEFAULT_KDF`, `KEYFILE_KDF`), error messages and `ExitError`, `readfile`, `readsecretfile` and `writefile`, `randbytes`, `wipe`, `ct_equal`, `value_barrier`, size arithmetic that cannot wrap around |
| Versions | `src/version.h` | Program version (`PACKAGE_VERSION`); name and magic of each file format (`FORMAT_NAME_100` and `MAGIC_100`, `FORMAT_NAME_120` and `MAGIC_120`, `FORMAT_NAME_130` and `MAGIC_130`, `FORMAT_NAME_140` and `MAGIC_140`) |
| Keys | `src/keys.h`, `src/keys.cpp` | Key file parser (four or eight keys), phrase prompt, KDF parameter checks (`kdf_ok`, `kdf_written`), key derivation (`derive_keys` for formats 1.2.0 and 1.0.0, `derive_keys_130` for format 1.3.0, `derive_keys_140` for format 1.4.0) with the check that a key file fits the format, the branch-free hexadecimal digit (`hex_digit`) |
| Container | `src/container.h`, `src/container.cpp` | `seal` and `unseal`: the container of format 1.4.0, which `seal` writes, and of every format that `unseal` reads, the tag, the order of operations |
| Cipher | `src/groovychacha_cipher.h`, `src/groovychacha_cipher.cpp` | `GroovyChaChaCipher`, for formats 1.2.0 and 1.0.0: the tweak of every block and the encryption of the blocks with ChaCha20; `GroovyChaChaCipher512`, for formats 1.3.0 and 1.4.0 (`GroovyChaChaCipher130` and `GroovyChaChaCipher140`): the three keys of every segment, a block in format 1.3.0, and the encryption of the blocks with three ChaCha20 streams; the padding (`unpad32`, `pad64`, `unpad64`) |
| ChaCha20 | `src/chacha20.h`, `src/chacha20.cpp`; `src/chacha20_simd.h`, `src/chacha20_x86.cpp`, `src/chacha20_arm.cpp` | The ChaCha20 block function (RFC 8439) on many blocks at once, each with a key and a counter of its own (`chacha20_blocks`). Two implementations that give the same bytes: portable code, one block at a time; and vector code, AVX2 on x86-64 (8 blocks at once) and NEON on arm64 (4 blocks at once), used where the build has it and the CPU can run it (`chacha20_vector_available`) |
| Hashes | `src/sha256.h`, `src/sha512.h`, `src/blake2b.h` (+ `.cpp`) | SHA-256 with HMAC-SHA-256; SHA-512 with HMAC-SHA-512, a copy of those of SillyDES (@sec:st-10); BLAKE2b (RFC 7693) with Argon2's variable-length hash $H'$ |
| KDF | `src/kdf.h`, `src/kdf.cpp` | Argon2i and Argon2id (RFC 9106) and the memory check that precedes them |
| Armor | `src/armor.h`, `src/armor.cpp`, `src/crc32.h`, `src/crc32.cpp` | Binary to text conversion for e-mail, with CRC-32, between the tag lines of each format |
| Text | `src/text.h`, `src/text.cpp`, `src/unicode_tables.h` | The canonical form of a phrase (UTF-8 check, Unicode normalisation, removal of invisible characters, at most 1000 characters), computed in constant time; decoding of a key file or e-mail text that comes from another system. The tables are generated by `tools/gen_unicode.cpp` |
| Tests | `test/test_primitives.cpp`, `test/test_e2e.cpp`, `test/unicode_conformance.cpp`, `test/text_reference.cpp`, `test/residue_core.cpp`, `test/ct_valgrind.cpp`, `test/ct_timing.cpp`, `tools/ct_branches.sh`, `test/seal_frozen.cpp` | Unit tests of the primitives and of every format, the sealing of formats 1.3.0, 1.2.0 and 1.0.0 that the tests use, end-to-end tests of the binary, the Unicode conformance check, the plain normaliser that the one of the program is compared with, the memory residue scan, and the constant-time checks (Valgrind with secrets marked uninitialised, a statistical timing test, a branch report of the disassembly) |

Every cryptographic algorithm is implemented here from its standard; no cryptographic library is linked. The same holds for the Unicode normalisation of a phrase. The normative document for each one, and what it is checked against (by `test_primitives` unless stated otherwise):

| Algorithm | Standard | Implementation | Tested against |
|---|---|---|---|
| ChaCha20 | RFC 8439 | `src/chacha20.cpp` (portable); `src/chacha20_x86.cpp` (AVX2) and `src/chacha20_arm.cpp` (NEON) | RFC 8439: the quarter round of section 2.1.1, the block function of section 2.3.2 and the five vectors of appendix A.1, the encryption of section 2.4.2 and the three vectors of appendix A.2, on the portable code and on the vector code; the portable code against the vector code on random keys, nonces and counters |
| SHA-256 | FIPS 180-4 | `src/sha256.cpp` | The FIPS 180-4 examples (empty message, `"abc"`, the two-block message, one million `a`) |
| HMAC-SHA-256 | RFC 2104 (FIPS 198-1) | `src/sha256.cpp` | RFC 4231 test cases 2 and 6 |
| SHA-512 | FIPS 180-4 | `src/sha512.cpp` | The FIPS 180-4 examples (empty message, `"abc"`, the two-block message of SHA-512, one million `a`) |
| HMAC-SHA-512 | RFC 2104 (FIPS 198-1) | `src/sha512.cpp` | RFC 4231 test cases 2 and 6 |
| BLAKE2b | RFC 7693 | `src/blake2b.cpp` | RFC 7693 vectors |
| Argon2i, Argon2id, $H'$ | RFC 9106 (version 0x13) | `src/kdf.cpp`, `src/blake2b.cpp` | RFC 9106 vectors and the reference implementation's vectors |
| CRC-32 | IEEE 802.3, as in zlib | `src/crc32.cpp` | Standard check value of `"123456789"` |
| Normalisation (NFKC) | Unicode Standard Annex #15, Unicode 18.0.0 | `src/text.cpp`; tables generated from the Unicode Character Database into `src/unicode_tables.h` | The complete `NormalizationTest.txt` of that version (target `check_unicode`); a fixed subset in `test_primitives`; in both, the plain normaliser of the tests (`test/text_reference.cpp`) |
| The formats themselves | [@Sec:st-5; @sec:st-6] | `src/keys.cpp`, `src/groovychacha_cipher.cpp`, `src/container.cpp` | Known answers of each format: the keys, the tweaks of blocks 0 and 259 (in format 1.3.0 the keys of blocks 0, 1 and 259, in format 1.4.0 the tweak key at n of 0, 1, 5, 8 and 16 and the keys of segments 0, 1 and 259), ten blocks, and six blocks across the wrap of the counter (in format 1.4.0 also runs of blocks across the end of a segment at n of 1, 5 and 8), computed by an independent implementation (Python's `hmac` and `hashlib` with the ChaCha20 of its `cryptography` library); in formats 1.3.0 and 1.4.0 also the keys of a phrase through Argon2i and through Argon2id, with OpenSSL's Argon2 (`openssl kdf`), and containers of that implementation, which the program opens (in format 1.4.0 at n of 8, 1 and 16) |

## Layers and module dependencies {#sec:st-2}

The program is layered. Higher layers call lower ones; nothing calls upward. `common` is used by almost everything and is omitted from some arrows below for readability.

In words: `main` drives everything. It asks `keys` for key input, `container` for sealing or unsealing, `armor` for text conversion, `common` for file I/O and the platform layer for the environment variables. `container` combines `keys` (key derivation) with `groovychacha_cipher` and `sha256` or `sha512` (the tag). `groovychacha_cipher` uses `sha256` (HMAC) for the tweaks of formats 1.2.0 and 1.0.0, `sha512` for the keys of the segments of format 1.4.0 and of the blocks of format 1.3.0, and `chacha20` for the keystream. `chacha20` calls the vector code (`chacha20_x86.cpp` with AVX2 or `chacha20_arm.cpp` with NEON, declared in `chacha20_simd.h`) where the build has it, and asks the platform layer (`cpu_has_avx2`) whether an x86-64 CPU has AVX2. `keys` uses `sha256` and `sha512` (HMAC) to derive the keys and `kdf` (Argon2i and Argon2id) for phrases, and `kdf` uses `blake2b`. `keys` and `armor` use `text` for what comes from outside as text: the phrase, the key file and the e-mail message. The platform layer is below everything else: `common`, `keys`, `kdf`, `chacha20` and `main` call it, and it calls nothing of the program but `wipe`.

```mermaid
flowchart TD
    main["main.cpp<br/>CLI and orchestration"]
    armor["armor<br/>high2low / low2high"]
    crc["crc32<br/>Crc32"]
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys,<br/>derive_keys_130,<br/>derive_keys_140,<br/>kdf_ok, kdf_written"]
    cipher["groovychacha_cipher<br/>GroovyChaChaCipher,<br/>GroovyChaChaCipher512<br/>(130, 140),<br/>unpad32, pad64, unpad64"]
    chacha20["chacha20<br/>chacha20_blocks"]
    chacha20simd["chacha20_x86,<br/>chacha20_arm<br/>AVX2 and NEON"]
    kdf["kdf<br/>argon2 (i, id)"]
    blake2b["blake2b<br/>Blake2b,<br/>blake2b_long"]
    sha256["sha256<br/>Sha256, Hmac256"]
    sha512["sha512<br/>Sha512, Hmac512"]
    text["text<br/>canonical_phrase,<br/>decode_text"]

    main --> armor
    main --> container
    main --> keys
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
    kdf --> blake2b
```

Below these units are `common` and the platform layer, and the arrows show what calls them:

```mermaid
flowchart TD
    main["main.cpp"]
    container["container"]
    keys["keys"]
    cipher["groovychacha_cipher"]
    chacha20["chacha20"]
    kdf["kdf"]
    text["text"]
    common["common<br/>Buf, SecretBuf,<br/>file I/O, randbytes,<br/>errorexit, ct_equal"]
    platform["platform<br/>files, random numbers,<br/>memory, hardening,<br/>cpu_has_avx2,<br/>environment variables"]

    main --> common
    main --> platform
    chacha20 --> platform
    kdf --> platform
    container --> common
    cipher --> common
    keys --> common
    keys --> platform
    text --> common
    common --> platform
```

## Class and data model {#sec:st-3}

Most units are free functions; the stateful parts are small classes and structs.

In words: `GroovyChaChaCipher` is the cipher of formats 1.2.0 and 1.0.0. At construction it keys an `Hmac256` object with the tweak key, keeps the nonce of the file, and builds the head of the message of a tweak from the format: its name and ` block`, and in format 1.2.0 the salt of the file. The HMAC object is keyed once, and its pad states are reused for the tweak of every block (`tweak`), one HMAC output for one tweak. `crypt` computes the tweaks eight at a time and hands them to `chacha20_blocks`, so the vector code gets full batches. `GroovyChaChaCipher512` is the cipher of formats 1.3.0 and 1.4.0, and `GroovyChaChaCipher130` and `GroovyChaChaCipher140` make it for each: format 1.3.0 with n = 0, so that a segment is a block, and format 1.4.0 with the n of the file. At construction it keys an `Hmac512` object with the tweak key of 64 bytes, keeps the three nonces and n, and builds the heads of the two messages of the keys of a segment: `GroovyChaCha 1.4.0 segment AB` and `GroovyChaCha 1.4.0 segment C`, or `GroovyChaCha 1.3.0 block AB` and `GroovyChaCha 1.3.0 block C`, each followed by the salt of 32 bytes. `keys_ab(s)` gives keys A and B of segment *s*, the two halves of one output, and `keys_c(k)` the output whose halves are key C of segments 2*k* and 2*k* + 1. `crypt` takes up to eight blocks at a time, computes the keys of a segment when a block of a new segment comes, and calls `chacha20_blocks` three times, once for each stream with its nonce (@sec:st-5-3). ChaCha20 keeps nothing between calls: `chacha20_blocks` is a free function, and every block brings its own key. `KeyInput` carries what the user supplied: a phrase, or the four or eight keys of a key file, with their number (`nkeys`) and the name of the file for the message of error 5. `KeyMaterial` is what is left after derivation: the tweak key, the MAC key and the mask of the length byte; `KeyMaterial130` is the same for formats 1.3.0 and 1.4.0, with a tweak key and a MAC key of 64 bytes. `KdfParams` are the Argon2 parameters and the variant (Argon2id or Argon2i), stored in the file header. `PhraseScan` is what the constant-time pass over a phrase found (@sec:st-7-1). `Format` names a format, and `FormatInfo` is its row in the table `FORMATS` of `src/common.cpp`: the name, the version that messages give, the magic, whether the salt is in the message of a tweak or of a key of a block or segment, the number of keys of a key file, and the lengths of the salt, the block, the header and the tag and the number of nonces.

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
    class Hmac256 {
        +Sha256 inner
        +Sha256 outer
        +Hmac256(key, klen)
        +mac(msg, n, out) void
    }
    class Sha256 {
        +uint32 h[8]
        +uint8 buf[64]
        +uint64 total
        +update(p, n) void
        +final(out) void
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

    GroovyChaChaCipher *-- Hmac256
    Hmac256 *-- "2" Sha256
```
```mermaid
classDiagram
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
    class Hmac512 {
        +Sha512 inner
        +Sha512 outer
        +Hmac512(key, klen)
        +mac(msg, n, out) void
    }
    class Sha512 {
        +uint64 h[8]
        +uint8 buf[128]
        +uint64 total
        +update(p, n) void
        +final(out) void
    }

    GroovyChaChaCipher512 <|-- GroovyChaChaCipher130
    GroovyChaChaCipher512 <|-- GroovyChaChaCipher140
    GroovyChaChaCipher512 *-- Hmac512
    Hmac512 *-- "2" Sha512
```

What goes from one step of a run to the next, and the row of the table of the formats:

```mermaid
classDiagram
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

    KeyInput ..> KeyMaterial : derive_keys
    KdfParams ..> KeyMaterial : derive_keys
    KeyInput ..> KeyMaterial130 : derive_keys_130, derive_keys_140
    KdfParams ..> KeyMaterial130 : derive_keys_130, derive_keys_140
    KeyMaterial ..> GroovyChaChaCipher : tweakkey
    KeyMaterial130 ..> GroovyChaChaCipher512 : tweakkey
    FormatInfo ..> GroovyChaChaCipher : name, salt_in_tweak
    FormatInfo ..> KeyMaterial : name in the labels
```

The constants of the formats are in `src/common.h` and `src/version.h`:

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
| platform (`platform_posix.cpp`, `platform_win32.cpp`) | `secure_zero`, `os_random`, `open_input`, `read_input`, `open_output`, `commit_output`, `remove_output`, `write_output`, `close_file`, `same_file`, `readable_by_others`, `available_memory`, `cpu_has_avx2`, `harden_process`, `exit_process`, `lock_memory`, `secret_map`, `lock_stack`, `scrub_stack`, `secure_alloc`, `locked_alloc` (and their `free`), `write_message`, `utf8_args` (Windows), `stdin_is_terminal`, `read_secret_line`, and one function for each environment variable: `level_requested`, `lock_required`, `argon2i_requested`, `argon2id_requested`. The scan build adds the hook `residue_scan_at_exit` (@sec:st-9) |
| keys | `readkeyfile`, `getphrase(confirm)`, `kdf_ok`, `kdf_written`, `derive_keys`, `derive_keys_130`, `derive_keys_140`, `hex_digit` |
| container | `seal`, `unseal` (with `keys_512`, `crypt_512` and `open_512` inside, for formats 1.3.0 and 1.4.0) |
| groovychacha_cipher | `unpad32`, `pad64`, `unpad64` |
| seal_frozen (tests only, `test/seal_frozen.cpp`) | `seal_frozen` (formats 1.0.0, 1.2.0 and 1.3.0, with `seal_130` inside), `seal_format` (any format, through `seal` or `seal_frozen`), `pad32` |
| chacha20 | `chacha20_blocks`, `chacha20_vector_available`, `chacha20_quarter_round` (`chacha20.h`); `chacha20_avx2` and `chacha20_neon` (`chacha20_simd.h`, in `chacha20_x86.cpp` and `chacha20_arm.cpp`) |
| kdf | `argon2` (`argon2id` is the same with the variant fixed) |
| blake2b | `blake2b_long` |
| armor | `high2low`, `low2high` |
| text | `decode_text`, `canonical_phrase`; for the tests `phrase_scan`, `normalize`, `ct_sort` |

## Program flow {#sec:st-4}


### Top level {#sec:st-4-1}

`main` (`wmain` on Windows, which first turns the UTF-16 arguments into UTF-8 with `utf8_args`) first calls `harden_process`, which switches on the data-independent timing mode of the CPU on arm64 where it has one, sets the core-file limit to zero and clears the dumpable flag (on Windows: an access list on the process, mitigation policies and no crash dialog; @sec:st-12), so a crash leaves no core file and other processes of the same user cannot attach a debugger or read the process memory, and then `lock_stack`, which locks a window of stack in RAM. When everything has returned it calls `scrub_stack`, which wipes the same window, so that temporaries and spilled registers the compiler left behind are gone too, and then `exit_process`, which ends the process with `_exit` (`TerminateProcess` on Windows): the vector registers can still hold plaintext (glibc copies through them), and exit-time code, such as the dynamic linker resolving a lazily bound symbol, would save them on the stack after the wipe. In between, `run` does everything else inside one `try` block (@sec:st-8); it is `noinline`, so that its frame lies below the frame of `main` and inside the window that `scrub_stack` wipes.

`run` prints the usage text and returns 3 when there are no arguments. Otherwise `parse_args` takes the four arguments that every run needs (`act=`, `in=`, `out=`, and `key=` or `phrase`) and at most one word of each of the three optional kinds (the level, `level=medium`, `level=high` or `level=max`, in any case; the phrase KDF, `argon2i` or `argon2id`; `requirelock`), in any order, so four to seven in all. Fewer than four or more than seven is error 3, an unknown option (`format=` among them), an invalid value of `act=` or a value of `level=` that names no level (`level_of_name`) error 4, a duplicate error 9 and a missing argument error 10. `argon2i` together with `argon2id` is error 9, and so is `phrase` together with `key=`, where the key file would not be used; `argon2i` or `argon2id` when encrypting with a key file is error 10. All of this is decided before a phrase is asked. `run` then decides which level and which KDF an encryption writes (below), asks for the phrase, rejects an output that is the same file as the input or as the key file (`same_file`: by name, and by device and inode, so links and other spellings count too), reads the key file (four keys or eight), warns on stderr when its mode lets other users read it (`readable_by_others`; the run goes on and the exit code is unchanged), reads the input and runs the selected pipeline. Output is written last and only if everything before it succeeded.

```mermaid
flowchart TD
    start(["start"]) --> noargs{{"no arguments?"}}
    noargs -- yes --> usage["print usage, exit 3"]
    noargs -- no --> parse["parse_args<br/>exit 3, 4, 9 or 10 on error"]
    parse --> choose["level and KDF to write<br/>exit 4 if GROOVYCHACHA_LEVEL names no level"]
    choose --> usephrase{{"phrase option?"}}
    usephrase -- yes --> getphrase["getphrase(confirm = encrypting)<br/>exit 10 if refused on a pipe"]
    usephrase -- no --> same
    getphrase --> same{{"out is the same file<br/>as in or as the key file?"}}
```

When the names of the files are accepted, the key file and the input are read:

```mermaid
flowchart TD
    same{{"out is the same file<br/>as in or as the key file?"}}
    same -- yes --> e6["exit 6"]
    same -- no --> haskey{{"key= given?"}}
    haskey -- yes --> readkey["readkeyfile, exit 1 or 5<br/>warning if others can read it"]
    haskey -- no --> read
    readkey --> read["readfile(in), exit 1 on error"]
```

Once the input is read, the pipeline of the action runs and the output is written:

```mermaid
flowchart TD
    read["readfile(in), exit 1 on error"] --> enc{{"encrypting?"}}
    enc -- yes --> seal["seal<br/>exit 5, 7, 14 or 15"]
    seal --> emE{{"e-mail style?"}}
    emE -- yes --> h2l["high2low"]
    emE -- no --> write
    h2l --> write
    enc -- no --> emD{{"e-mail style?"}}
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
| Key file | no KDF runs: the variables are ignored, a word is error 10, and the four KDF bytes of the container are `KEYFILE_KDF`; the key file must fit the format, eight keys, or `seal` stops with error 5 (@sec:st-6-3) |
| Locking | `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` (`lock_required`) sets `KeyInput::require_lock`, for encryption and decryption alike |

Decryption follows the file and needs no level or KDF word; one that is given is checked for duplicates, contradictions and its value like any other and then ignored, and so are the variables. The format comes from the magic of a container, and for an e-mail text from its tag lines, which must name the format of the container between them; in format 1.4.0 n comes from header byte 8. The KDF variant and its parameters come from header bytes 4 to 7, which must be one of the two sets that encryption writes (@sec:st-6-1). A key file must fit the format of the file, or `unseal` stops with error 5 before any key is used.

Out-of-memory (`std::bad_alloc`) anywhere between reading and writing is caught in `main` and reported as error 7. In phrase mode `argon2` checks beforehand, with `available_memory()` of the platform layer, that the machine has the memory that the KDF parameters ask for (2 GiB, and 64 MiB for the rest of the process) and exits with error 7 itself, because Linux would otherwise grant the allocation and kill the process later (on Windows the commit of the table fails instead, which is error 7 as well).

### Encryption sequence {#sec:st-4-2}

In words: `seal` is given n, from the level, and the KDF parameters, and writes format 1.4.0, the only format that the program writes. It refuses an n above 16 with error 13, draws a random 32-byte salt and three random 12-byte nonces, derives the key material with `derive_keys_140` (for a phrase through Argon2, for a key file directly from its 64 bytes; then HMAC-SHA-512 with the labels of the format, and the tweak key from n and the three nonces as well, so they are drawn first; @sec:st-5-1), pads the plaintext to a multiple of 64 bytes with `pad64`, encrypts every block with three ChaCha20 streams under the keys of its segment (`GroovyChaChaCipher140`), puts the 77-byte header in front and appends a 64-byte HMAC-SHA-512 tag over everything before it (encrypt-then-MAC). The buffer is reserved once for the whole container, so the plaintext is never copied. `derive_keys_140` first checks that a key file fits the format, and stops with error 5 if it does not (@sec:st-6-3). The tests make the containers of formats 1.3.0, 1.2.0 and 1.0.0 with `seal_frozen` (`test/seal_frozen.cpp`), which does the same with the sizes, the keys and the cipher of each of them: `derive_keys`, `pad32` and `GroovyChaChaCipher` with a 16-byte salt, one nonce and HMAC-SHA-256 in formats 1.2.0 and 1.0.0, and `derive_keys_130`, `pad64` and `GroovyChaChaCipher130` with the 76-byte header of format 1.3.0.

The salt and the nonces are drawn inside `seal` (and for the tests `seal_frozen`) and nowhere else; no interface lets a caller supply them, and `seal` exits with error 14 if the random source fails or returns an all-zero salt or nonce, or two equal nonces. This is an invariant of the design, not a convenience: every segment, and in the formats that the program reads every block, is encrypted with ChaCha20 keys of its own, and the fresh salt and nonces are what separate the keys of one file from those of every other file (@sec:an-8-1).

```mermaid
sequenceDiagram
    participant M as main
    participant C as container<br/>(seal)
    participant R as common<br/>(randbytes)
    participant K as keys<br/>(derive_keys_140)

    M->>C: seal(data, keys, n, kdf)
    Note over C: exit 13 if n<br/>is above 16
    C->>R: randbytes(salt, 32)
    C->>R: randbytes(nonces, 36)
    Note over C: exit 14 if<br/>the salt or<br/>a nonce is<br/>all zero, or<br/>two nonces<br/>are equal
    C->>K: derive_keys_140(keys, salt,<br/>n, nonces, kdf)
    K-->>C: KeyMaterial130<br/>(tweakkey, mackey, lenmask)
```
```mermaid
sequenceDiagram
    participant M as main
    participant C as container<br/>(seal)
    participant O as Groovy<br/>ChaCha<br/>Cipher140
    participant H as Hmac512

    C->>C: reserve room for header, padding, tag
    C->>C: pad64(data, lenmask), in place
    C->>O: construct(tweakkey, nonces,<br/>salt, n), then crypt(data),<br/>in place
    Note over O: one keyed<br/>HMAC state
    loop each batch of up to eight blocks
        O->>O: keys_ab(s) and keys_c(s >> 1)<br/>for each new segment s = j >> n
        O->>O: chacha20_blocks three times:<br/>a keystream block per block<br/>and stream, counter j mod 2^32
        O->>O: XOR the three keystream<br/>blocks into each block
    end
    C->>C: insert header (magic G C 01 40,<br/>kdf params, n, salt, three nonces)
    C->>H: mac(header and ciphertext)<br/>with mackey
    H-->>C: 64-byte tag
    C->>C: append tag
    C-->>M: data holds the container
```

### Decryption sequence {#sec:st-4-3}

In words: `unseal` first takes the format from the magic (`format_of_magic`), and for an e-mail text checks that it is the format of the tag lines, then the size against the header, one block and the tag, the KDF parameters against the two sets that encryption writes, and in format 1.4.0 that n is at most 16, because those bytes are not yet authenticated. It derives the keys, recomputes the HMAC over the whole file except the tag and compares it in constant time. Only if the tag matches does it decrypt. Every failure gives the same error 13, so the program says nothing about which check failed; a key file that does not fit the format of the file is error 5, from the key derivation, before any key is used. In formats 1.3.0 and 1.4.0 `unseal` hands over to `open_512` after these checks: it reads the salt and the three nonces, derives the keys with `derive_keys_130` or `derive_keys_140` (`keys_512`), checks the 64-byte HMAC-SHA-512 tag in constant time, decrypts with `GroovyChaChaCipher130` or `GroovyChaChaCipher140` (`crypt_512`) and removes the padding with `unpad64`. The diagram shows format 1.4.0; formats 1.2.0 and 1.0.0 take the same steps with `derive_keys`, HMAC-SHA-256, `GroovyChaChaCipher` and `unpad32`.

```mermaid
sequenceDiagram
    participant M as main
    participant U as container<br/>(unseal, open_512)
    participant K as keys<br/>(derive_keys_140)
    participant H as Hmac512
    participant O as Groovy<br/>ChaCha<br/>Cipher140

    M->>U: unseal(data, keys, tagged)
    U->>U: magic must be G C 01 40, G C 01 30, G C 01 20<br/>or G C 01 00, of the format<br/>of the tag lines if any
    U->>U: check size (header, at least one block,<br/>a multiple of the block, tag)
    U->>U: kdf_written(params from header),<br/>n at most 16
    alt any check fails
        U-->>M: exit 13
    end
    U->>K: derive_keys_140(keys, salt,<br/>n, nonces, kdf)
    K-->>U: KeyMaterial130
    U->>H: mac(data without tag) with mackey
    H-->>U: expected tag
    U->>U: ct_equal with the stored tag
    alt tag differs
        U-->>M: exit 13
    end
    U->>O: construct(tweakkey, nonces,<br/>salt, n), then crypt(ciphertext<br/>part of data), in place
    U->>U: slide plaintext over the header,<br/>wipe stale tail and tag
    U->>U: unpad64(data, lenmask), wiping the padding
    U-->>M: data holds the plaintext
```
