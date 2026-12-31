# The encryption scheme {#sec:rd-4}

@Sec:rd-4-1 gives the keys of a file, @sec:rd-4-2 the steps that one block goes through, and @sec:rd-4-3 what is written to the file, each for format 1.4.0 first, then for format 1.3.0, and then for formats 1.2.0 and 1.0.0.

[]{#sec:rd-3}Encryption works on blocks of 512 bits, 64 bytes, in formats 1.4.0 and 1.3.0, and of 256 bits, 32 bytes, in formats 1.2.0 and 1.0.0. In format 1.4.0 the blocks of a file are grouped in *segments* of 2^n blocks, the last of which may have fewer, and every block is XORed with three blocks of 64 bytes of ChaCha20 keystream, one under each of the three *keys of its segment*, each with a random nonce of the file of its own and the number of the block as the counter. The level sets n: 8 at `medium`, the default, 5 at `high` and 0 at `max`, where a segment is one block. Format 1.3.0 does the same with three *keys of the block* for every block. In formats 1.2.0 and 1.0.0 every block is XORed with 32 bytes of ChaCha20 keystream, made with the *tweak* of the block as the ChaCha20 key, the random nonce of the file and the number of the block as the counter. The blocks are not chained: each one is encrypted on its own, and decryption is the same operation.

| | Format 1.4.0 | Format 1.3.0 | Formats 1.2.0 and 1.0.0 |
|---|---|---|---|
| Block | 512 bits | 512 bits | 256 bits |
| Cipher steps | 3, ChaCha20 under each of the three keys of the segment, XORed together | 3, ChaCha20 under each of the three keys of the block, XORed together | 1, ChaCha20 with the tweak of the block as its key |
| Keys of a block | the three of its segment of 2^n blocks, 256 bits each, secret, made from the salt of the file and the segment number | three of 256 bits, secret, made from the salt of the file and the block number | one tweak of 256 bits, secret: the ChaCha20 key of the block; in format 1.2.0 made from the salt of the file as well |
| Nonces | three of 96 bits, one for each stream, random for every file | the same as format 1.4.0 | one of 96 bits, random for every file |
| Key | 512 bits: the eight lines of a key file, or what the phrase derivation gives | the same as format 1.4.0 | 256 bits: the four lines of a key file, or what the phrase derivation gives |

The key K is 512 bits in formats 1.4.0 and 1.3.0, the eight lines of a key file or 64 bytes that Argon2 makes from the phrase, and 256 bits in formats 1.2.0 and 1.0.0, four lines or 32 bytes. HMAC-SHA-512 in formats 1.4.0 and 1.3.0, and HMAC-SHA-256 in the others, makes the key of the tweaks, the key of the authentication tag and the mask of the length byte from all bits of K and the random salt of the file, and in formats 1.4.0 and 1.3.0 the key of the tweaks from the three nonces as well, in format 1.4.0 with n. So every bit of the key influences every step, and two files encrypted with the same key file share no key.

In format 1.4.0 every segment gets three keys of its own, made with HMAC-SHA-512 under the key of the tweaks: keys A and B are the two halves of one output for the segment, and key C is half of an output for a pair of segments. Format 1.3.0 makes them in the same way for every block. In formats 1.2.0 and 1.0.0 every block gets its own tweak, an HMAC-SHA-256 under the key of the tweaks of the block number (in format 1.2.0 of the salt of the file and the block number), and that tweak is the ChaCha20 key of the block. So every segment, and in the older formats every block, within one file or across files, is encrypted by ChaCha20 instances of its own; the blocks of a segment differ in the counter. No two blocks share a keystream, so equal plaintext blocks give unrelated ciphertext blocks and a large file shows no pattern. An attacker has no more than half a keystream block of one ChaCha20 key in formats 1.2.0 and 1.0.0, and in formats 1.4.0 and 1.3.0 only the XOR of the three keystream blocks of a block, which is what the strength of the cipher depends on (@sec:rd-2). The whole output is protected by an HMAC tag, HMAC-SHA-512 in formats 1.4.0 and 1.3.0 and HMAC-SHA-256 in the others, which is checked before anything is decrypted, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

## The keys of a file {#sec:rd-4-1}

Every key of a file is made with HMAC under K from a label and the salt: HMAC-SHA-512 in formats 1.4.0 and 1.3.0, HMAC-SHA-256 in formats 1.2.0 and 1.0.0. Each label starts with the name of the format.

In format 1.4.0, K is 64 bytes: the eight keys of the key file in their order, or 64 bytes that Argon2 makes from the phrase and the salt. The salt has 32 bytes, the file has three nonces of 12 bytes, nonce A, nonce B and nonce C, and n is the byte of the header that the level sets. Block j lies in segment s = floor(j / 2^n):

| Key | How it is made |
|---|---|
| Tweak key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 tweak`, the byte n, the salt and the three nonces |
| MAC key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 pad` and the salt |
| Keys A and B of segment s, 32 bytes each | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.4.0 segment AB`, the salt, and the number s as 8 bytes, most significant first: the first 32 bytes of the output are key A, the last 32 key B; the first segment is number 0 |
| Key C of segment s, 32 bytes | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.4.0 segment C`, the salt, and the number floor(s / 2) as 8 bytes, most significant first: the first 32 bytes of the output for an even s, the last 32 for an odd s |

In format 1.3.0, K, the salt and the nonces are those of format 1.4.0, and there is no n; every block has keys of its own:

| Key | How it is made |
|---|---|
| Tweak key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.3.0 tweak`, the salt and the three nonces |
| MAC key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.3.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-512 under K of `GroovyChaCha 1.3.0 pad` and the salt |
| Keys A and B of block j, 32 bytes each | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.3.0 block AB`, the salt, and the number j as 8 bytes, most significant first: the first 32 bytes of the output are key A, the last 32 key B; the first block is number 0 |
| Key C of block j, 32 bytes | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.3.0 block C`, the salt, and the number floor(j / 2) as 8 bytes, most significant first: the first 32 bytes of the output for an even j, the last 32 for an odd j |

In formats 1.2.0 and 1.0.0, K is 32 bytes: the four keys of the key file in their order, or 32 bytes that Argon2 makes from the phrase and the salt. The salt has 16 bytes, and the file has one nonce of 12 bytes. The name of the format, `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`, is written N below:

| Key | How it is made |
|---|---|
| Tweak key, 32 bytes | HMAC-SHA-256 under K of `N tweak` and the salt |
| MAC key, 32 bytes | HMAC-SHA-256 under K of `N mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-256 under K of `N pad` and the salt |
| Tweak T_i of block i, 32 bytes, format 1.2.0 | HMAC-SHA-256 under the tweak key of `GroovyChaCha 1.2.0 block`, the salt, and the number i as 8 bytes, most significant first; the whole output; the first block is number 0 |
| Tweak T_i of block i, 32 bytes, format 1.0.0 | HMAC-SHA-256 under the tweak key of `GroovyChaCha 1.0.0 block` and the number i as 8 bytes, most significant first; the whole output; the first block is number 0 |

There is no cipher key of the file and no label for one: the tweak of a block is its ChaCha20 key, and in formats 1.4.0 and 1.3.0 the three keys of a segment or of a block are its ChaCha20 keys. So every bit of K and every bit of the salt matters to every key and tweak, and two files made with the same key file share none of them. In formats 1.4.0 and 1.3.0 the tweak key takes the three nonces as well, so two files with the same salt still have keys of their own in every segment and every block, and every message fits in one block of SHA-512, so an output costs two compressions: three for every segment of format 1.4.0 and for every block of format 1.3.0, since keys A and B take one output and an output for key C serves two. In format 1.4.0 the tweak key takes n as well, so two files with the same salt and the same nonces at two levels have keys of their own. In format 1.2.0 the salt is also in the message of every tweak, so the tweaks of two files differ in their input even under the same tweak key; that gives format 1.2.0 the better bound of @sec:an-3-2 when an attacker has the files of many keys at once, and the bound of @sec:an-3-3 for the files of many key files. The message of a tweak is 48 bytes in format 1.2.0 and 32 in format 1.0.0; both fit in one block of SHA-256, so a tweak costs the same in both.

## One block {#sec:rd-4-2}

Encryption is performed in four steps. In format 1.4.0:

```
Step  0: Rounding the file size up to a multiple of 64 bytes.
         The missing bytes (1 to 64) are filled up with random
         information from the system random generator; the last
         byte holds the masked length.
Step  1: The three 256-bit keys A, B and C of segment
         s = floor(j / 2^n), made with the tweak key from the
         labels, the salt and the segment number. They serve the
         2^n blocks of the segment.
Step  2: The ChaCha20 block function (RFC 8439) three times: with
         key A and nonce A, key B and nonce B, and key C and
         nonce C, each with counter j mod 2^32. Each gives 64
         bytes of keystream; all of them are used.
Step  3: XOR of the plaintext block with the three keystream
         blocks. The result is the ciphertext block.
```

In one line, for block j of segment s with plaintext P_j, keys A_s, B_s and C_s and the nonces N_A, N_B and N_C: the ciphertext block is P_j XOR ChaCha20(A_s, N_A, j mod 2^32) XOR ChaCha20(B_s, N_B, j mod 2^32) XOR ChaCha20(C_s, N_C, j mod 2^32), with all 64 bytes of each. Decryption is the same operation. Within a segment each stream is ChaCha20 as it is normally used, one key and one nonce at counters that follow each other. The counter wraps after 2^32 blocks (256 GiB); 2^n divides 2^32, so a segment never crosses the wrap, and every segment has its own keys. The last byte of the padding holds the number of data bytes in the last block (0 to 63) in its low six bits and two random bits above them, XORed with the mask of the length byte.

Format 1.3.0 takes the same steps with the keys A_j, B_j and C_j of block j, made from the number j, in the place of those of a segment: it is format 1.4.0 at n = 0, with labels of its own and without n in the tweak key.

In formats 1.2.0 and 1.0.0:

```
Step  0: Rounding the file size up to a multiple of 32 bytes.
         The missing bytes (1 to 32) are filled up with random
         information from the system random generator; the last
         byte holds the masked length.
Step  1: The 256-bit tweak T_i of block i, made with the tweak
         key from the label, the salt (format 1.2.0) and the
         block number.
Step  2: The ChaCha20 block function (RFC 8439) with key T_i,
         the nonce of the file and counter i mod 2^32. It gives
         64 bytes of keystream; the first 32 are used.
Step  3: XOR of the plaintext block with those 32 bytes. The
         result is the ciphertext block.
```

In one line, for block i with plaintext P_i, tweak T_i and the nonce N: C_i = P_i XOR the first 32 bytes of ChaCha20(T_i, N, i mod 2^32). That is the ChaCha20 encryption of RFC 8439 section 2.4 of 32 bytes with that key, nonce and initial counter. Decryption is the same operation. The last 32 bytes of each 64-byte keystream block are not used. The counter wraps after 2^32 blocks (128 GiB); every block has its own key. The last byte of the padding holds the number of data bytes in the last block (0 to 31) in its low five bits and three random bits above them, XORed with the mask of the length byte. @Ch:pictures draws these steps in every format and the way from the key file or the phrase to the keys.

## The file {#sec:rd-4-3}

The output consists of: a 4-byte header (G, C, 1, 0x40 for format 1.4.0, G, C, 1, 0x30 for format 1.3.0, G, C, 1, 0x20 for format 1.2.0 and G, C, 1, 0 for format 1.0.0: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), in format 1.4.0 the byte n, the salt (32 bytes in formats 1.4.0 and 1.3.0, 16 in the others), the nonces (three of 12 bytes in formats 1.4.0 and 1.3.0, nonce A, nonce B and nonce C, and one in the others), the encrypted blocks, and an HMAC tag over all of it: 64 bytes of HMAC-SHA-512 in formats 1.4.0 and 1.3.0, 32 bytes of HMAC-SHA-256 in the others. The MAC key is as long as K, made from the same key as the tweaks. Decryption reads the format from the first four bytes, and stops with error 13 if they name no format, or in format 1.4.0 if n is above 16. A key file that does not fit the format is error 5. Decryption checks the tag before it decrypts anything and stops with error 13 if the tag does not match. Formats 1.2.0 and 1.0.0 have the same layout and the same sizes, format 1.3.0 has the same layout with sizes of its own, and format 1.4.0 that of format 1.3.0 with the byte n:

| | Format 1.4.0 | Format 1.3.0 | Formats 1.2.0 and 1.0.0 |
|---|---|---|---|
| Before the encrypted blocks | 77 bytes = 4 + 4 + 1 + 32 + 3 × 12 | 76 bytes = 4 + 4 + 32 + 3 × 12 | 36 bytes = 4 + 4 + 16 + 12 |
| Block | 64 bytes | 64 bytes | 32 bytes |
| Padding | 1 to 64 bytes | 1 to 64 bytes | 1 to 32 bytes |
| Tag | 64 bytes | 64 bytes | 32 bytes |
| File for a message of 1 byte | 205 bytes | 204 bytes | 100 bytes |

A message of b bytes gives a file of 77 + 64 × (floor(b / 64) + 1) + 64 bytes in format 1.4.0, of 76 + 64 × (floor(b / 64) + 1) + 64 bytes in format 1.3.0, and of 36 + 32 × (floor(b / 32) + 1) + 32 bytes in formats 1.2.0 and 1.0.0.

The byte n is 8, 5 or 0 in a file that the program writes, for `medium`, `high` and `max`. Decryption takes any n from 0 to 16 from the file; the tag covers it, and the tweak key is made from it, so a file whose n is changed does not open.

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0; nothing reads them, but the tag covers them. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the nonces come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails or gives a salt or a nonce of zeros only, or two equal nonces in formats 1.4.0 and 1.3.0. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it gives every file its own tweaks and its own nonces, so that every segment and every block, in one file or across files, has cipher instances of its own.
