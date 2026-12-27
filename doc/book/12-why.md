# Why use GroovyChaCha? {#sec:rd-2}


## In short {#sec:rd-2-1}

What you get, with a key file of random keys:

- **A 512-bit key in format 1.3.0.** Every guess at the key is checked on the authentication tag of a file. The best approach known is to try every key: about 2^512 guesses, or about 2^256 steps on a quantum computer (Grover's algorithm), each checked on one file, with negligible memory. These are the figures of a 512-bit key. A block is encrypted under three ChaCha20 keys of 256 bits at once, and about 2^256 sets of three keys fit any block, so a known block does not give its keys away.
- **A 256-bit key in formats 1.2.0 and 1.0.0.** The same, with about 2^256 guesses, or about 2^128 steps on a quantum computer. These are the figures of a 256-bit key, which is also the key length of ChaCha20.
- **Authentication.** A file that is changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing of a phrase.** One guess at a phrase takes 2 GiB of memory and about 7.7 seconds, or about 1.8 seconds when the file is made with Argon2id (@sec:rd-2-5).

What you pay:

- **Review.** GroovyChaCha is a hobby project, and no person has reviewed the construction. The figures above are those of the best attacks known: no attack on the scheme is known that does better than trying every key. How far they are proven, and from which assumptions, is in @sec:an-3, in an analysis done by AI models, its latest update with Claude Opus 5.5. They hold for a key file of random keys; with a phrase, the phrase sets the strength (@sec:rd-7). For format 1.3.0 the bound of @sec:an-3-4 of the analysis reaches about 2^512 evaluations of HMAC-SHA-512 but only about 2^257 calls of ChaCha20: the second figure counts an event of the proof, not an attack, and the best attack known is the key search of 2^512.

If you need a standard, reviewed construction, use ChaCha20-Poly1305 or AES-256-GCM from a reviewed library. GroovyChaCha has ChaCha20 at its core, and that does not make it a standard mode: the tweak per block around ChaCha20, the three streams of format 1.3.0 and the key derivation are GroovyChaCha's own. @Sec:an-11-1 puts the attacks on ChaCha20-Poly1305 beside those on formats 1.2.0 and 1.3.0, each with its work, data and memory.

## Where the strength comes from {#sec:rd-2-2}

Two things carry it:

- **HMAC under all key bits.** From the 64 key bytes and the random salt of a file, HMAC-SHA-512 makes the key of the authentication tag and the mask of the length byte in format 1.3.0, and with the three random nonces of the file the key of the tweaks as well; formats 1.2.0 and 1.0.0 make all three with HMAC-SHA-256 from the 32 key bytes and the salt. Each of them depends on every key bit, and a guess at the key is checked on the tag. So no part of the key can be tested on its own: a guess needs all 512 bits, or all 256. That is where the figures 2^512 and 2^256 come from: the key lengths of HMAC-SHA-512 and HMAC-SHA-256 as the program uses them.
- **Cipher instances of its own for every block.** The secret tweak of a block is the ChaCha20 key of that block, and with the random salt and the random nonce every block of every file is encrypted by its own instance of ChaCha20. In format 1.3.0 every block has three ChaCha20 keys of its own, one for each stream, and every stream a random nonce of its own. The program draws the salt and the nonces for every encryption, and no option switches that randomness off (@sec:rd-4). An attacker therefore never gets two blocks of one instance to compare: of each ChaCha20 key he sees at most 32 bytes of keystream, half of one keystream block at one nonce and counter, and only where he knows the plaintext. In format 1.3.0 no keystream of a single key is seen at all, only the XOR of the three keystream blocks of a block. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. Keystream of an instance is made by your machine only, and it makes no more than that. The stated strength depends on this rule.

## Why ChaCha20 {#sec:rd-2-3}

All three formats use ChaCha20 as RFC 8439 specifies it: a 256-bit key, a 96-bit nonce and a 32-bit block counter, giving 64 bytes of keystream per block function. Formats 1.2.0 and 1.0.0 use the first 32 bytes of each, with the tweak of a block as the 256-bit key; format 1.3.0 uses all 64 bytes of three block functions for every block, one under each key of the block. ChaCha20 runs as portable code on every CPU, or as vector code (AVX2 on x86-64, NEON on arm64), with the same bytes as the result. Both use only additions, XORs and fixed rotations: there are no table lookups, and no memory access and no branch depends on the key or the data.

ChaCha20 is the stream cipher of Daniel J. Bernstein (2008) that RFC 8439 specifies for IETF protocols; it is one of the ciphers of TLS, SSH and WireGuard, and it has had public analysis since 2008. The published attacks reach 7.5 of its 20 rounds, and each of them needs many keystream blocks of one key at inputs that the attacker chooses, 2^27 at the least. A key of formats 1.2.0 and 1.0.0 makes half a keystream block, at one input; a key of format 1.3.0 makes one keystream block, at one input, and that block is never seen alone. For the 20 rounds nothing cheaper than trying every key is known: about 2^256 work, about 2^128 on a quantum computer.

In formats 1.2.0 and 1.0.0 the ChaCha20 key has the length of K: the tweak of a block is the full 32 bytes that HMAC-SHA-256 gives, so the one layer stands at the level of K. A search for the key of one block takes about 2^256 work, about 2^128 on a quantum computer; it needs the plaintext of that block and opens no other block. A shorter K would cap every ChaCha20 key at the length of K; 256 bits is the smallest K that does not fall below the key of ChaCha20, also against a quantum computer, where Grover's search over 256 bits takes about 2^128 evaluations. HMAC-SHA-256 is the hash function that fits a 256-bit key: RFC 2104 asks for an HMAC key at least as long as the output of the hash, one output of 32 bytes is exactly one tweak, which is one ChaCha20 key for one block of 32 bytes, and the tag is 256 bits. @Part:security gives the reasoning in full.

Format 1.3.0 has a K of 512 bits, twice the key of ChaCha20, and puts three ChaCha20 keys on every block of 64 bytes. With one key on such a block, a known block would test a guess of that key: about 2^256 work. With two keys, 512 bits of key on 512 bits of block, a known block fixes both up to about two candidates, and a meet-in-the-middle finds them with about 2^257 block functions and memory for 2^256 keystream blocks. With three keys, 768 bits of key on 512 bits of block, about 2^256 sets of three keys fit any block: the same search finds a set that fits, and it is the set of the block with a chance of about 2^-256. What is left is the search for K, or for the tweak key of the file: about 2^512 work either way, about 2^256 on a quantum computer. This takes ChaCha20 not to be a group: no single key gives the XOR of the keystream blocks of three keys. HMAC-SHA-512 fits a key of 512 bits as HMAC-SHA-256 fits one of 256: one output of 64 bytes is keys A and B of one block, one more output gives key C to two blocks, and the tag is 512 bits. [@Sec:an-3-4; @sec:an-5-7; @sec:an-7-7] gives the reasoning and the counts.

ChaCha20 is specified in RFC 8439, an informational RFC of the IRTF; the construction around it has had no outside review.

## What the ChaCha20 layer does {#sec:rd-2-4}

A guess at the key is checked on the tag; the cipher is not run for it. The ChaCha20 layer is the only step between a plaintext block and its ciphertext block: the block is XORed with keystream made under the tweak of the block, or in format 1.3.0 under its three keys. The tweaks and the keys of the blocks are never written to a file; each one is used only as a ChaCha20 key of its block. The one HMAC value that a file holds is the tag at its end, and every file has its own MAC key.

The 2^256 of a key search comes from HMAC-SHA-256, and the 2^512 of format 1.3.0 from HMAC-SHA-512. The ChaCha20 layer does two things:

- **It is necessary.** A tweak XORed onto the data before and after a keystream would cancel, and a tweak XORed onto the data alone would be HMAC output laid onto the plaintext. The tweak has to go through the cipher, and it does so as the key.
- **It keeps the HMAC values out of sight.** Someone who knows the plaintext sees keystream and never a tweak, so an attack on HMAC-SHA-256 or HMAC-SHA-512 that needs its outputs has nothing to start from. Guessing a tag succeeds with a chance of 2^-256 per try, 2^-512 in format 1.3.0; the generic forgery by an internal collision needs about 2^128 tagged messages under one MAC key, 2^256 in format 1.3.0, and a MAC key makes one tag. The tag carries all of the integrity: the cipher does not mix the bits of a block, so someone who knows a plaintext block and could make a changed file pass the tag could put a text of his choice in its place.

In formats 1.2.0 and 1.0.0, if the rule of one instance per block is ever broken, ChaCha20 remains as it is normally used. That needs a tweak used twice: two files of one key file with the same random 128-bit salt, a chance of about 2^-65 for 2^32 files. Their nonces then still differ, and the blocks concerned are protected by ChaCha20 under one key with two nonces, which is the standard use of ChaCha20: about 2^256 work for a key search, about 2^128 on a quantum computer, the same figures as the search for K, with a known block of one of the two files and negligible memory. Only the same 96-bit nonce as well, a chance of 2^-224 for a pair of files, about 2^-161 for 2^32 files, would XOR the two files with the same keystream, so that the XOR of their plaintexts could be read without any work. That is a key and a nonce used twice, which no use of ChaCha20 withstands.

In format 1.3.0 the salt has 256 bits, and two files of one key file share it with a chance of about 2^-193 for 2^32 files. They then share the MAC key and nothing else: the tweak key takes the three nonces as well, so the keys of their blocks still differ. Two files share the keys of their blocks only with the same salt and the same three nonces, a chance of about 2^-544 for a pair of files and an even chance near 2^272 files; their blocks would then have the same keystream, and the XOR of their plaintexts could be read without any work.

The counter of ChaCha20 is the number of the block, and it wraps after 2^32 blocks (128 GiB, 256 GiB in format 1.3.0); every block has its own key. Files are made by the owner's machine only.

Two blocks of one file get the same tweak with an even chance only after about 2^128 blocks (2^133 bytes), and even then their counters differ; in format 1.3.0 the same holds for the keys of a stream. After the wrap of the counter two blocks run ChaCha20 at the same nonce and counter under different keys, so no keystream repeats there either. The quantum attacks on tweaked constructions that find a hidden period (Simon's algorithm) need a secret value XORed onto an input that the attacker chooses, and the encryption to be run on a superposition of inputs. No format has such a value, because the tweak is the key and the message never enters the cipher, and there is no such access.

## What "slow" means {#sec:rd-2-5}

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 37 MB/s with a key file in format 1.3.0, about 41 MB/s in formats 1.2.0 and 1.0.0 | you. An attacker who guesses the key does not run the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: 9 SHA-256 compressions (4 for the MAC key, 5 for the tag), or 9 SHA-512 compressions in format 1.3.0 | the attacker |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.7 seconds with Argon2i, which is the default, and about 1.8 seconds with Argon2id | the attacker. It is what protects a phrase (@sec:rd-7) |

Measured on an Intel Core Ultra 7 265 under Linux, on one core, as the `ci` preset builds the program (vector code: AVX2), best of three: formats 1.2.0 and 1.0.0 with program 1.0.0, format 1.3.0 with the program that writes all three formats. That program, built and measured the same way, takes 0.448 s to encrypt and 0.441 s to decrypt 16 MiB in format 1.3.0, 0.391 s and 0.382 s in format 1.2.0, and 0.405 s and 0.398 s in format 1.0.0. Formats 1.2.0 and 1.0.0 run at about the same speed, since a tweak is two compressions in both, and format 1.3.0 takes about 10 to 15% longer. A phrase costs the same in every format.

| | Format 1.3.0 | Formats 1.2.0 and 1.0.0 |
|---|---|---|
| 1 MiB with a key file | 0.035 s to encrypt, 0.034 s to decrypt | 0.036 s to encrypt, 0.038 s to decrypt |
| 16 MiB with a key file | 0.448 s to encrypt and 0.441 s to decrypt, about 37 MB/s (0.404 s and 0.397 s, about 42 MB/s, with the portable ChaCha20 code only, `-DGROOVYCHACHA_SIMD=OFF`) | 0.41 s to encrypt and 0.40 s to decrypt, about 41 MB/s (0.38 s and 0.37 s, about 45 MB/s, with the portable ChaCha20 code only) |
| ChaCha20 keystream alone, into memory | 667 MB/s with the portable code, 3011 MB/s with AVX2 (the info line of `test_primitives`) | the same |
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.7 s | the same |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s | the same |
| Peak memory with a phrase | 2.0 GiB | the same |
| File for a message of 1 byte | 204 bytes = 76 header + 64 block + 64 tag | 100 bytes = 36 header + 32 block + 32 tag |

One HMAC-SHA-256 per 32-byte block, two SHA-256 compressions, sets the speed of formats 1.2.0 and 1.0.0, and three SHA-512 compressions with three ChaCha20 block functions per 64-byte block set that of format 1.3.0, so the vector code does not make the program faster.

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 9 ms to a run on 1 MiB and about 13 ms to one on 16 MiB.
