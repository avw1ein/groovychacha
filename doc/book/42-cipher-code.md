# The cipher and the files in the code {#ch:cipher-code}

## The cipher in detail {#sec:st-5}

Each format has four parts: the keys of one container, one block through ChaCha20, the blocks of a file with their keys and counters, and the padding. In formats 1.2.0 and 1.0.0 they are the same but for the names in the labels and the message of a tweak; format 1.3.0 has each of them in a form of its own, given after theirs in each section, and format 1.4.0 is format 1.3.0 with the keys of a segment of 2^n blocks in the place of those of a block, given after format 1.3.0.

### Key derivation {#sec:st-5-1}

`derive_keys` in `src/keys.cpp`. K is the 32 bytes of the key file, or 32 bytes of Argon2 output for a phrase; from K on the two cases are the same. Every key is HMAC-SHA-256 under K of a label of its own and the salt, so the keys are outputs of one PRF at different inputs, and every key depends on every bit of K and on the salt:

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

N is the format, 1.2.0 or 1.0.0. The label is the format name, a space and a word, without a terminating zero, followed by the 16 bytes of the salt; `derive_keys` builds it from `format_info(format).name`, and every format name has 18 characters. One `Hmac256` keyed with K computes the three outputs. There is no cipher key and no label for one: the tweak of a block is its ChaCha20 key (@sec:st-5-3). The phrase arrives here in its canonical form (@sec:st-7-1), with 20 to 1000 characters; its bytes are the Argon2 password (@sec:st-7-2). Two files never share a key, because each has a salt of its own. K, the HMAC output that is not kept and the Argon2 output are wiped before `derive_keys` returns.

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

### One block {#sec:st-5-2}

In formats 1.2.0 and 1.0.0 the block is 32 bytes. Block *i* of a file is XORed with the first 32 bytes of the ChaCha20 keystream block (RFC 8439, section 2.3) with the key `T_i`, the tweak of the block (@sec:st-5-3), the 12-byte nonce of the header and the block counter *i* mod 2^32:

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

In format 1.3.0 the block is 64 bytes, and block *j* is XORed with three whole keystream blocks, one of each stream, each with a key of its own (@sec:st-5-3), the nonce of its stream and the counter *j* mod 2^32:

`c_j = m_j XOR ChaCha20(T_j^A, nonce A, j mod 2^32) XOR ChaCha20(T_j^B, nonce B, j mod 2^32) XOR ChaCha20(T_j^C, nonce C, j mod 2^32)`

All 64 bytes of each keystream block are used. In format 1.4.0 block *j* takes the keys of its segment *s* = floor(*j* / 2^n) (@sec:st-5-3), with the same nonces and counter:

`c_j = m_j XOR ChaCha20(T_s^A, nonce A, j mod 2^32) XOR ChaCha20(T_s^B, nonce B, j mod 2^32) XOR ChaCha20(T_s^C, nonce C, j mod 2^32)`

Within a segment each stream is ChaCha20 under one key and one nonce at counters that follow each other. The block function is the same in every format.

A quarter round (`chacha20_quarter_round`) is additions of 32-bit words, XORs and rotations by 16, 12, 8 and 7 bits. The words of the state are read and written little-endian, whatever the byte order of the machine.

`chacha20_blocks(keys, counter, nonce, out, n)` in `src/chacha20.cpp` runs *n* blocks: block *k* has the key at `keys + 32k` and the counter (`counter` + *k*) mod 2^32, and its 64 bytes of keystream go to `out + 64k`. It has two implementations that give the same bytes:

- The portable code runs one block at a time.
- The vector code runs many blocks at once, one in each 32-bit lane of the vector registers, each lane with its own key and counter: `src/chacha20_x86.cpp` with AVX2, 8 blocks at once (`chacha20_avx2`), and `src/chacha20_arm.cpp` with NEON, 4 blocks at once (`chacha20_neon`), behind `src/chacha20_simd.h`. `chacha20_blocks` gives the vector code as many full groups as there are and runs the rest in the portable code.

`chacha20_blocks` uses the vector code where `chacha20_vector_available()` says that the build has it (the CMake option `GROOVYCHACHA_SIMD`, @sec:st-9) and the CPU can run it: on x86-64 when `cpu_has_avx2` of the platform layer says so (@sec:st-11-2), on arm64 always, because NEON is in every arm64 CPU. The choice is made when the program runs: `chacha20_vector_available` asks the CPU at its first call and keeps the answer in a static constant, since CPUID and XGETBV at every call would cost more than the eight blocks of a batch. The overload with a sixth argument, `vector`, lets a test make the choice.

### The blocks of a file {#sec:st-5-3}

The tweak `T_i` of block *i* is 32 bytes (`tweak(i, out)`): in format 1.2.0 HMAC-SHA-256 under the tweak key of the label `GroovyChaCha 1.2.0 block`, the 16 bytes of the salt and *i* as 8 bytes, most significant first, a message of 48 bytes; in format 1.0.0 HMAC-SHA-256 under the tweak key of the label `GroovyChaCha 1.0.0 block` and *i* as 8 bytes, a message of 32 bytes. Either message fits in one block of SHA-256, so a tweak of format 1.2.0 or 1.0.0 is two compressions with the pad states of the key. The cipher keeps the message without *i* (`head_`) and wipes it in its destructor. The whole output is the tweak; one HMAC output is one tweak. The first block of a file is number 0. The counter of block *i* is *i* mod 2^32, so it wraps after 2^32 blocks (128 GiB); every block has its own key.

`crypt(p, n, first)` works in place on *n* bytes, a multiple of 32, whose first block is block number `first` of the file. It computes the tweaks of eight blocks, hands them to `chacha20_blocks` with the counter of the first of them, so that the vector code gets full batches, XORs the first 32 bytes of each keystream block into its block, and goes on with the next eight. The tweaks and the keystream are wiped when the last block is done. A run that starts at a later block gives the same bytes as that part of a run from block 0.

There is no chaining between the blocks and no file-wide cipher key. A flipped ciphertext bit flips the same plaintext bit, as in any stream cipher; the tag, checked before anything is decrypted (@sec:st-4-3), is what refuses a changed file. The tweak key depends on every bit of K and on the salt, so every block of every file is encrypted with its own ChaCha20 key. The same holds in format 1.3.0, for the three keys of every block, and in format 1.4.0, for the three keys of every segment.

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

### Padding {#sec:st-5-4}

`pad32`, which only the tests call (in `test/seal_frozen.cpp`), appends random bytes so the length becomes a multiple of 32, with at least one byte of padding (1 to 32 bytes). The last byte holds the number of data bytes in the last block (0 to 31) in its low five bits and three random bits above them, XORed with `lenmask`.

`unpad32` is only called after authentication has succeeded; it takes the low five bits of the last byte XOR `lenmask` as the length of the last block and wipes the bytes it removes. Both work in place on the caller's buffer.

`pad64` and `unpad64` do the same for formats 1.3.0 and 1.4.0 with blocks of 64 bytes: 1 to 64 bytes of padding, and the number of data bytes in the last block (0 to 63) in the low six bits of the last byte, with two random bits above them, XORed with `lenmask`.

## File formats {#sec:st-6}


### Binary container {#sec:st-6-1}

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

The KDF parameters of a container are checked before use, also in a container made with a key file: `unseal` takes the four bytes only when they are one of the two sets that encryption writes (`kdf_written`: `ARGON2I_KDF` or `ARGON2ID_KDF`), and anything else is error 13, before Argon2 runs. The header is read before the tag can be checked, so this is what keeps a file from choosing a small table or a single pass for the phrase of whoever opens it. `kdf_ok` is the bound of the derivation code itself: `logm` (log2 of the Argon2 memory in KiB) 10 to 21, lanes `p` 1 to 8, so at most 2 GiB of memory, and the variant byte (header byte 7): 0 is Argon2id with passes `t` 1 to 4, 1 is Argon2i with `t` 3 to 8, anything else is rejected. Only a test reaches that range, with `KeyInput::any_kdf`, to seal and open containers with a table of 1 MiB. `seal` writes the parameters that `main` passes to it. With a phrase that is `DEFAULT_KDF`, which is `ARGON2I_KDF` (`logm=21, t=6, p=4, variant=1`: 2 GiB, six passes, four lanes), unless the word `argon2id` or `GROOVYCHACHA_ARGON2ID=1` asks for `ARGON2ID_KDF` (`logm=21, t=1, p=4, variant=0`: 2 GiB, one pass, four lanes; RFC 9106's first recommendation); @sec:st-4-1 has the order of the words and the variables. With a key file it is `KEYFILE_KDF`, the bytes of `ARGON2ID_KDF` (21, 1, 4, 0): no KDF runs for a key file and nothing reads them, but the tag covers them and `kdf_written` must accept them. Decryption reads the variant from the header and needs no word. `argon2` in `kdf.cpp` is one implementation for both variants: Argon2i is the data-independent addressing of the first half pass applied to every pass, with the type 1 in the address blocks and in the initial hash. All of this holds in every format: the four bytes stand at the same place in the header of each.

### E-mail (armored) format {#sec:st-6-2}

`high2low` appends a `0xFF` end marker, encodes the bytes with a 64-character alphabet (`0-9 : ;`, `A-Z`, `a-z`; three bytes become four characters), starts a new line after every 60 encoded characters, and wraps the result in a BEGIN line (N is the count of encoded characters) and an END line, each with an empty line before and after it:

```
*BEGIN GroovyChaCha 1.4.0 message, valid char: N
...
*END GroovyChaCha 1.4.0 message, CRC: C
```

with the name of the format of the container, `GroovyChaCha 1.4.0`, which the program writes, or for a text of an older release `GroovyChaCha 1.3.0`, `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`; the lines between them are the same for the same bytes.

C is the register of a CRC-32 over the bytes including the end marker (IEEE 802.3, reflected polynomial 0xEDB88320, initial value all ones, without the final inversion), written as a signed 32-bit number. The newline is LF, so equal containers give equal text. `low2high` first undoes the encoding another system may have given the text (`decode_text`: a UTF-8 byte order mark is removed, UTF-16 with a byte order mark becomes bytes), finds the first BEGIN line of any of the four formats, decodes exactly N valid characters while ignoring everything else (whitespace, line breaks, quoting damage, the surrounding mail text), finds the END line, checks the CRC-32 and removes the end marker. A line may end in LF, CR LF or CR. The BEGIN line must start at the beginning of a line, and the END line is looked for where the body ends and then at the beginning of every line after it, so a message whose tag lines are quoted or indented is not found. No BEGIN line of the four formats (a BEGIN line of any other format counts as none) is error 8; no END line of the format of the BEGIN line after the body, or a body shorter than N, is error 11; a CRC that differs is error 12. The CRC only catches transmission damage; authenticity comes from the HMAC checked afterwards in `unseal`. `low2high` gives the format of the tag lines to `run`, which passes it to `unseal`: a container of another format between them is error 13.

### Key file {#sec:st-6-3}

Four or eight keys of 16 hexadecimal digits, one per line, the first word of the line; the rest of the line is a comment. Empty lines and lines that start with `;` are skipped, and spaces and tabs before a key are allowed. After the fourth key the next line that is neither empty nor a comment decides: when its first word is a key, the file has eight keys, and the three such lines after it must hold keys as well (error 5 otherwise); when it is anything else, the file has four keys, and that line and the rest are not read, as the text after the keys of `sample.key` is not. What follows the eighth key is not read. `readkeyfile` returns the number of keys, which `KeyInput::nkeys` keeps. It passes the file through `decode_text` first and takes LF, CR LF and CR as line endings, so a key file saved by an editor on another system, with a UTF-8 byte order mark or as UTF-16 with a byte order mark, gives the same keys. The text is read by `readsecretfile` into a `SecretBuf`, the locked and wiped buffer that also holds the phrase, and the digits are decoded by `hex_digit` without a branch or a table index on them. A file that cannot be read is error 1; anything else that is not four or eight such keys is error 5, which names the file and never its contents.

The four keys are the 32 bytes of K of formats 1.2.0 and 1.0.0, the key of the HMAC-SHA-256 that derives every key of a container (@sec:st-5-1), so all 256 bits count; the eight keys are the 64 bytes of K of formats 1.3.0 and 1.4.0, the key of their HMAC-SHA-512, so all 512 bits count. A key file fits the formats of its size only: `derive_keys`, `derive_keys_130` and `derive_keys_140` stop with error 5 for a key file of eight keys in formats 1.2.0 and 1.0.0 and for one of four in formats 1.3.0 and 1.4.0 (@sec:st-5-1), so a key file of four keys opens files and encrypts nothing. Releases 1.0.0 to 1.2.3 read the first four keys of a key file of eight and ignore the rest; @sec:rd-7 warns against giving them one.

## Phrase input {#sec:st-7}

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

`getphrase` asks with `Enter key phrase (20 to 1000 characters): ` and, when encrypting on a terminal, a second time with `Repeat key phrase: `. Echo is switched off on a terminal, and switched back on by a destructor however the prompt is left; a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP restores it too and flushes the typed input, and after SIGCONT the echo goes off again. If the echo cannot be switched off, `read_secret_line` reads nothing and the program stops with error 10. (On Windows the console mode switches the echo off; a Windows console delivers the line as UTF-16, which `utf16_to_utf8` turns into UTF-8 in constant time, and a line that starts with Ctrl+Z is the end of the input; @sec:st-11-2.) The phrase is read by `read_secret_line` of the platform layer with `read(2)`, one byte at a time (on Windows with `ReadFile`, or with `ReadConsoleW` from a console), into a `SecretBuf` that is reserved once for all that is kept of a line, 16002 bytes, so no stdio buffer holds a copy and the buffer never grows: what a line has beyond that is read and not kept, and `canonical_phrase` refuses the line as too long (@sec:st-7-1). Piped input is read once and never confirmed. The confirmation compares canonical forms: their lengths, and then their bytes with `ct_equal`.

### The canonical form of a phrase {#sec:st-7-1}

What a terminal or a pipe delivers for one typed phrase differs between systems, keyboards and shells. `canonical_phrase` in `src/text.cpp` turns the line it is given into the bytes that are hashed, in these steps, the same ones for encryption and decryption:

| Step | What | If it fails |
|---|---|---|
| 1 | Remove one trailing CR | |
| 2 | The bytes must be well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF | refused |
| 3 | No control character (U+0000-001F, U+007F-009F), so no tab and no escape sequence of an arrow key | refused |
| 4 | Normalise: compatibility decomposition, removal of the code points with the property Default_Ignorable_Code_Point, canonical ordering, canonical composition. This is NFKC of the text without its invisible characters | |
| 5 | Remove trailing spaces | |
| 6 | At least 20 and at most 1000 code points must be left | refused |

Step 4 makes one phrase of an accent typed as a separate character, of full-width and half-width forms, of no-break and other spaces and of ligatures, and removes zero width characters, soft hyphens, direction marks, variation selectors and a byte order mark. Leading spaces, case and look-alike characters are left as they are. A line of more than 16000 bytes, a CR at its end not counted, is refused as too long before step 1 and without being looked at: that is 16 bytes for each of the 1000 code points, and `test_primitives` computes from the tables that a code point of the canonical form needs no more than that when it is typed in its parts. A refused phrase is asked again on a terminal and is error 10 otherwise; that happens before the key derivation, so an unusable phrase never costs the 2 GiB of Argon2 and never ends in error 13.

**These rules are part of the file format**: they decide which keys a phrase gives. So are the tables in `src/unicode_tables.h`, which `tools/gen_unicode.cpp` makes from the Unicode Character Database, version 18.0.0: 5982 decompositions, 422 ranges of combining classes, 961 composition pairs and 17 ranges of ignorable code points; Hangul syllables are computed. Characters that a later Unicode version adds pass through unchanged. `test_primitives` compares a SHA-256 of the tables with a stored value, so that tables of another version cannot slip in under the same format name.

**The canonical form is computed in constant time.** No branch, no memory address and no division depends on the characters of the phrase, and every loop runs to a bound that follows from the number of bytes of the line. `phrase_scan` in `src/text.cpp` does steps 1 to 6 in this way:

- The UTF-8 check and the decoding are one pass with its state in masks. A code point is put in the slot of its first byte; the slots of its other bytes hold nothing.
- Decomposition: every slot is compared with all 5982 entries of the table, and a Hangul syllable is taken apart with multiplications where the definition divides. What slot $i$ becomes goes to the cells from $6i$ on. Six cells for every byte are enough: the longest decomposition has 18 code points and replaces the three bytes of U+FDFA, and a code point of two or of four bytes becomes at most three.
- Every cell is compared with all 17 ranges of ignorable code points and all 422 ranges of combining classes.
- Canonical ordering is one sort of all cells, by the number of the starter before them, their class and their place. The sort is the merge exchange of Knuth (*The Art of Computer Programming*, volume 3, algorithm 5.2.2M): which cells are compared depends on their number alone, and two cells change places through a mask.
- Composition is one pass. The starter is kept in a variable while marks may still join it and is written when the next starter comes, with the place where it stood; every pair is compared with all 961 pairs of the table and with the arithmetic of Hangul.
- Every code point becomes four cells of one byte of UTF-8, and a second sort brings the bytes into their order and next to each other. One pass from the end drops the trailing spaces and counts the bytes and the code points.

A choice between two values is made with a mask (`sel`, and `sel64` for 64-bit values), never with a branch, and `value_barrier` stands where a mask is made, so that the compiler cannot turn it back into one. `canonical_phrase` is `phrase_scan` and the branches on what it found: whether the phrase can be used, and how long its canonical form is. So what an observer of the time or of the cache can learn of a phrase is the number of bytes of the line, the number of bytes of its canonical form, which is the length of what Argon2 is given, and the refusal. `normalize`, by which the tests reach step 4, is the same code with 18 cells for a code point.

A cell is a 64-bit word (the code point in 21 bits, its place in 17, its class in 8, the number of its starter in 17) and a byte cell a 32-bit word. They are in vectors with `LockedAllocator` like the phrase itself, so they are locked, wiped and unmapped when released, and the arrays on the stack that hold a decomposition are wiped before they are left. When the canonical form is made, the phrase is given a buffer of its own size, and the larger ones of the reader and of the normalisation are wiped and released before the keys are derived.

### From the phrase to the keys {#sec:st-7-2}

The bytes of the canonical phrase are the password of Argon2 (RFC 9106, version 0x13; `argon2` in `src/kdf.cpp`), and the salt is the salt of the container, 16 bytes, or 32 in formats 1.3.0 and 1.4.0. The output is K, 32 bytes, or 64 in formats 1.3.0 and 1.4.0, from which every key follows as it does with a key file (@sec:st-5-1).

| Parameters | Variant byte | Memory | Passes | Lanes | Written when |
|---|---|---|---|---|---|
| `ARGON2I_KDF`, which is `DEFAULT_KDF` | 1, Argon2i | 2 GiB (`logm` 21) | 6 | 4 | nothing asks; the word `argon2i`; `GROOVYCHACHA_ARGON2I=1` |
| `ARGON2ID_KDF` | 0, Argon2id | 2 GiB (`logm` 21) | 1 | 4 | the word `argon2id`; `GROOVYCHACHA_ARGON2ID=1` |

Argon2i addresses its memory independently of the phrase in every pass, which is what a machine shared with untrusted code needs, and runs more passes (RFC 9106, section 7.2). Argon2id does so only in the first half of the first pass, and is about four times faster. On the machine of the measurements a phrase adds about 7.7 s to a run with Argon2i and about 1.8 s with Argon2id (@sec:te-7).

Against a guess of the phrase both variants make the attacker fill 2 GiB for every guess that runs at the same time: 6 · 2^21 block compressions with Argon2i, 2^21 with Argon2id. Six passes are more than RFC 9106, section 7.2, asks of Argon2i with 2 GiB to rule out the known time-memory trade-offs; for one pass of Argon2id the same section gives a reduction of the time-area product by a factor of about 2.1 as the best known attack (@sec:an-9).

The choice is made when encrypting (@sec:st-4-1) and written in header bytes 4 to 7, which the tag covers. Decryption runs what the header says, which must be one of the two sets that encryption writes (`kdf_written`, @sec:st-6-1). Before the table is allocated `argon2` checks that the machine has the memory (error 7). The table is a `memfd_secret` mapping where the kernel (5.14 and later) and the lock limit allow it, and otherwise an ordinary private mapping that is locked in RAM when `RLIMIT_MEMLOCK` allows it; with `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` a table that cannot be locked is error 15 (@sec:st-12).

## Error handling {#sec:st-8}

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
