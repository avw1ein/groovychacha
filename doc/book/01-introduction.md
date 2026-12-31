\mainmatter

# Introduction {#sec:rd-introduction}

**THIS IS A HOBBY PROJECT**

This book is the complete description of GroovyChaCha: how to use it, how the encryption scheme is built, why the scheme is believed to hold, how the code is organised and how it is tested. It stands on its own and is meant to be read from the first page to the last.

The analysis of the scheme (@part:security) was done by AI models from the published literature; its latest update, for format 1.3.0, was done with Claude Opus 5.5, a fallback from Claude Mythos 5.2 because of recently introduced cryptanalysis content blocks. It is not an independent review.

GroovyChaCha gives you a way to protect your data, whether you keep it at home or send it throughout the world. The program provides two sorts of output, High-ASCII and Low-ASCII. You can use the first for security at home. The second one is aimed at e-mail.

It runs on Linux, macOS and Windows, each on x86-64 and arm64, and a file made on one of them opens on every other, with a key file or with a phrase typed in any language: the same phrase gives the same keys on every system. @Sec:rd-1 shows how to get it or build it.

The program writes file format 1.4.0, and reads it and the formats before it, 1.3.0, 1.2.0 and 1.0.0. All four are built on ChaCha20, the stream cipher of RFC 8439. Formats 1.4.0 and 1.3.0 are a 512-bit cipher under a 512-bit key: every 512-bit block is XORed with three ChaCha20 keystream blocks, made with three secret 256-bit keys and a nonce for each, and the file is authenticated with HMAC-SHA-512. In format 1.3.0 every block has three keys of its own. In format 1.4.0 three keys serve a *segment* of 2^n blocks, and the *level* of an encryption sets n: 256 blocks at `medium`, the default, 32 at `high` and one at `max`, where every block has keys of its own as in format 1.3.0. Formats 1.2.0 and 1.0.0 are one ChaCha20 layer on a 256-bit block, with a secret 256-bit tweak for every block that is the ChaCha20 key of that block, under a 256-bit key, and authenticated with HMAC-SHA-256. They differ in one input: in format 1.2.0 the tweak of every block is also made from the salt of the file (@sec:rd-4-1). See @sec:rd-2 for the reasoning behind these choices.

Every cryptographic algorithm in GroovyChaCha is implemented in this repository from its published standard; the program links no cryptographic library. ChaCha20 follows RFC 8439, SHA-256 and SHA-512 FIPS 180-4, HMAC RFC 2104, BLAKE2b RFC 7693, Argon2i and Argon2id RFC 9106, and the CRC-32 is the IEEE 802.3 polynomial used by zlib. Each implementation is checked against the test vectors of its standard by the tests (`ctest`). ChaCha20 is implemented twice, with the same bytes as the result: as portable code that runs on every CPU, and as vector code (AVX2 on x86-64, eight blocks at once; NEON on arm64, four blocks at once), which the program uses when the CPU it runs on can run it. The one piece of outside material is data: the Unicode tables behind the canonical form of a phrase (@sec:rd-7), generated from the Unicode Character Database into a source file; the normalisation itself is implemented here too, from Unicode Standard Annex #15, and passes the complete conformance file of that standard. The SHA-512 code is copied from SillyDES, a program by the same author. Only the composition of these pieces is GroovyChaCha's own: the tweak per block around ChaCha20, the three streams of formats 1.3.0 and 1.4.0, the segments of format 1.4.0 and the way the keys of a file are made, all described in @sec:rd-4.

Features:

- Format 1.4.0 written, and four file formats read: 1.4.0, 1.3.0, 1.2.0 and 1.0.0.
- Format 1.4.0: three ChaCha20 streams on a 512-bit block, each with a secret 256-bit key and a nonce of its own; three keys serve a segment of 256 blocks (`level=medium`, the default), 32 blocks (`level=high`) or one block (`level=max`), and every segment of every file has keys of its own.
- Format 1.3.0: three ChaCha20 streams on a 512-bit block, each with a secret 256-bit key of the block and a nonce of its own, so every block is encrypted by three instances of the cipher of its own.
- Formats 1.2.0 and 1.0.0: ChaCha20 on a 256-bit block, with a secret 256-bit tweak as the ChaCha20 key of the block, so every block is encrypted by its own instance of the cipher.
- A 512-bit key in formats 1.4.0 and 1.3.0: a key file of eight 64-bit keys, or 512 bits derived from a phrase. A 256-bit key in formats 1.2.0 and 1.0.0: a key file of four 64-bit keys, or 256 bits derived from a phrase.
- HMAC-SHA-512 authentication in formats 1.4.0 and 1.3.0 (512-bit key and tag), HMAC-SHA-256 in formats 1.2.0 and 1.0.0 (256-bit key and tag), checked before decryption.
- CRC-32 check on e-mail output.
- Key phrase (Argon2i, or Argon2id on request, 2 GiB of memory, salted) or key file.
- One phrase gives the same keys on every system, however it is typed (Unicode NFKC).
- Constant-time ChaCha20: only additions, XORs and fixed rotations, no key- or data-dependent memory access or branch. The same holds for the phrase on its way to the key derivation.
- Linux, macOS and Windows on x86-64 and arm64, the same file formats: files made on one open on every other.
- Self-contained: ChaCha20, SHA-256, SHA-512, HMAC, BLAKE2b, Argon2i, Argon2id and CRC-32 are implemented from their standards, with no external cryptographic library.
- Easy to use.
- Expensive to guess: every guess at a phrase costs 2 GiB of memory and about 7.7 seconds, or about 1.8 seconds for a file made with Argon2id. Encryption runs at about 212 MB/s at `medium`, 195 MB/s at `high` and 48 MB/s at `max` (@sec:rd-2-5).
