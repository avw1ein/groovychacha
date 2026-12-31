# The encryption scheme {#sec:rd-4}

@Sec:rd-4-1 gives the keys of a file, @sec:rd-4-2 the steps that one block goes through, and @sec:rd-4-3 what is written to the file.

[]{#sec:rd-3}Encryption works on blocks of 512 bits, 64 bytes. The blocks of a file are grouped in *segments* of 2^n blocks, the last of which may have fewer, and every block is XORed with three blocks of 64 bytes of ChaCha20 keystream, one under each of the three *keys of its segment*, each with a random nonce of the file of its own and the number of the block as the counter. The level sets n. The blocks are not chained: each one is encrypted on its own, and decryption is the same operation.

| Level | n | Blocks of a segment | Data of a segment |
|---|---|---|---|
| `max` | 0 | 1 | 64 bytes |
| `high` | 2 | 4 | 256 bytes |
| `medium`, the default | 8 | 256 | 16 KiB |

The key K is 512 bits, the eight lines of a key file or 64 bytes that Argon2 makes from the phrase. HMAC-SHA-512 makes the key of the authentication tag and the mask of the length byte from all bits of K and the random salt of the file, and the *tweak key*, the key of the keys of the segments, from the three nonces and n as well. So every bit of the key influences every step, and two files encrypted with the same key file share no key.

Every segment gets three keys of its own, made with HMAC-SHA-512 under the tweak key: keys A and B are the two halves of one output for the segment, and key C is half of an output for a pair of segments. So every segment, within one file or across files, is encrypted by ChaCha20 instances of its own; the blocks of a segment differ in the counter. No two blocks share a keystream, so equal plaintext blocks give unrelated ciphertext blocks and a large file shows no pattern. An attacker sees only the XOR of the three keystream blocks of a block, which is what the strength of the cipher depends on (@sec:rd-2). The whole output is protected by an HMAC-SHA-512 tag, which is checked before anything is decrypted, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

## The keys of a file {#sec:rd-4-1}

Every key of a file is made with HMAC-SHA-512 under K from a label and the salt. Each label starts with the name of the format, `GroovyChaCha 1.4.0`.

K is 64 bytes: the eight keys of the key file in their order, or 64 bytes that Argon2 makes from the phrase and the salt. The salt has 32 bytes, the file has three nonces of 12 bytes, nonce A, nonce B and nonce C, and n is the byte of the header that the level sets. Block j lies in segment s = floor(j / 2^n):

| Key | How it is made |
|---|---|
| Tweak key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 tweak`, the byte n, the salt and the three nonces |
| MAC key, 64 bytes | HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-512 under K of `GroovyChaCha 1.4.0 pad` and the salt |
| Keys A and B of segment s, 32 bytes each | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.4.0 segment AB`, the salt, and the number s as 8 bytes, most significant first: the first 32 bytes of the output are key A, the last 32 key B; the first segment is number 0 |
| Key C of segment s, 32 bytes | HMAC-SHA-512 under the tweak key of `GroovyChaCha 1.4.0 segment C`, the salt, and the number floor(s / 2) as 8 bytes, most significant first: the first 32 bytes of the output for an even s, the last 32 for an odd s |

There is no cipher key of the file and no label for one: the three keys of a segment are its ChaCha20 keys. So every bit of K and every bit of the salt matters to every key, and two files made with the same key file share none of them. The tweak key takes the three nonces and n as well, so two files with the same salt still have keys of their own in every segment, also when their nonces are equal and their levels differ. Every message fits in one block of SHA-512, so an output costs two compressions: three for every segment, since keys A and B take one output and an output for key C serves two.

## One block {#sec:rd-4-2}

Encryption is performed in four steps:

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

In one line, for block j of segment s with plaintext P_j, keys A_s, B_s and C_s and the nonces N_A, N_B and N_C: the ciphertext block is P_j XOR ChaCha20(A_s, N_A, j mod 2^32) XOR ChaCha20(B_s, N_B, j mod 2^32) XOR ChaCha20(C_s, N_C, j mod 2^32), with all 64 bytes of each. Decryption is the same operation. Within a segment each stream is ChaCha20 as it is normally used, one key and one nonce at counters that follow each other. The counter wraps after 2^32 blocks (256 GiB); 2^n divides 2^32, so a segment never crosses the wrap, and every segment has its own keys. The last byte of the padding holds the number of data bytes in the last block (0 to 63) in its low six bits and two random bits above them, XORed with the mask of the length byte. @Ch:pictures draws these steps and the way from the key file or the phrase to the keys.

## The file {#sec:rd-4-3}

The output consists of: a 4-byte header (G, C, 1, 0x40: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), the byte n, the salt (32 bytes), the three nonces of 12 bytes, nonce A, nonce B and nonce C, the encrypted blocks, and a tag of 64 bytes of HMAC-SHA-512 over all of it. The MAC key is as long as K, made from the same key as the tweak key. Decryption stops with error 13 if the first four bytes are not those of format 1.4.0 or if n is above 16, and with error 5 if the key file does not hold eight keys. It checks the tag before it decrypts anything and stops with error 13 if the tag does not match.

| Part | Size |
|---|---|
| Before the encrypted blocks | 77 bytes = 4 + 4 + 1 + 32 + 3 × 12 |
| Block | 64 bytes |
| Padding | 1 to 64 bytes |
| Tag | 64 bytes |
| File for a message of 1 byte | 205 bytes |

A message of b bytes gives a file of 77 + 64 × (floor(b / 64) + 1) + 64 bytes.

The byte n is 8, 2 or 0 in a file that the program writes, for `medium`, `high` and `max`. Decryption takes any n from 0 to 16 from the file; the tag covers it, and the tweak key is made from it, so a file whose n is changed does not open.

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0; nothing reads them, but the tag covers them. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the nonces come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails or gives a salt or a nonce of zeros only, or two equal nonces. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it gives every file its own keys and its own nonces, so that every segment, in one file or across files, has cipher instances of its own.
