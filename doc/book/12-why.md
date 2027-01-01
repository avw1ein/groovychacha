# Why use GroovyChaCha? {#sec:rd-2}


## In short {#sec:rd-2-1}

What you get, with a key file of random keys:

- **A 512-bit key.** Every guess at the key is checked on the authentication tag of a file. The best approach known is to try every key: about 2^512 guesses, or about 2^256 steps on a quantum computer (Grover's algorithm), each checked on one file, with negligible memory. These are the figures of a 512-bit key. A block is encrypted under three ChaCha20 keys of 256 bits at once, and at `max`, where every block has keys of its own, about 2^256 sets of three keys fit any block, so a known block does not give its keys away. At `medium` and `high` the keys of a segment serve its 2^n blocks, and two known blocks of one segment fix them: the search for them takes about 2^512 steps and memory for 2^256 keystream blocks, the level of the key search, and opens that segment alone (@sec:rd-2-3).
- **Authentication.** A file that is changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing of a phrase.** One guess at a phrase takes 2 GiB of memory and about 7.7 seconds, or about 1.8 seconds when the file is made with Argon2id (@sec:rd-2-5).

What you pay:

- **Review.** GroovyChaCha is a hobby project, and no person has reviewed the construction. The figures above are those of the best attacks known: no attack on the scheme is known that does better than trying every key. How far they are proven, and from which assumptions, is in @sec:an-3, in an analysis done by AI models, its latest update with Claude Opus 5.5. They hold for a key file of random keys; with a phrase, the phrase sets the strength (@sec:rd-7). The bounds of @sec:an-3 reach about 2^512 evaluations of HMAC-SHA-512 but only about 2^257 calls of ChaCha20. At `max` the second figure counts an event of the proof, not an attack; at `medium` and `high` the search for the keys of a segment makes about 2^258.6 such calls, in a work of about 2^512. The best attack known is the key search of 2^512 at every level.

If you need a standard, reviewed construction, use ChaCha20-Poly1305 or AES-256-GCM from a reviewed library. GroovyChaCha has ChaCha20 at its core, and that does not make it a standard mode: the three streams around ChaCha20, the keys of a segment and the key derivation are GroovyChaCha's own. @Sec:an-11-1 puts the attacks on ChaCha20-Poly1305 beside those on GroovyChaCha at its three levels, each with its work, data and memory.

## Where the strength comes from {#sec:rd-2-2}

Two things carry it:

- **HMAC under all key bits.** From the 64 key bytes and the random salt of a file, HMAC-SHA-512 makes the key of the authentication tag and the mask of the length byte, and with the three random nonces of the file and n the key of the keys of the segments as well. Each of them depends on every key bit, and a guess at the key is checked on the tag. So no part of the key can be tested on its own: a guess needs all 512 bits. That is where the figure 2^512 comes from: the key length of HMAC-SHA-512 as the program uses it.
- **Cipher instances of their own for every segment.** Every segment of 2^n blocks has three ChaCha20 keys of its own, one for each stream, and every stream a random nonce of its own, so every segment of every file is encrypted by ChaCha20 instances of its own. The program draws the salt and the nonces for every encryption, and no option switches that randomness off (@sec:rd-4). An attacker therefore gets little of any instance: no keystream of a single key is seen at all, only the XOR of the three keystream blocks of a block, and a key makes 2^n keystream blocks at counters that follow each other, 256 at `medium`, where the published attacks on reduced-round ChaCha need 2^27 or more of one key. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. Keystream of an instance is made by your machine only, and it makes no more than that. The stated strength depends on this rule.

## Why ChaCha20 {#sec:rd-2-3}

GroovyChaCha uses ChaCha20 as RFC 8439 specifies it: a 256-bit key, a 96-bit nonce and a 32-bit block counter, giving 64 bytes of keystream per block function. Every block of 64 bytes takes all 64 bytes of three block functions, one under each key of its segment. ChaCha20 runs as portable code on every CPU, or as vector code (AVX2 on x86-64, NEON on arm64), with the same bytes as the result. Both use only additions, XORs and fixed rotations: there are no table lookups, and no memory access and no branch depends on the key or the data.

ChaCha20 is the stream cipher of Daniel J. Bernstein (2008) that RFC 8439 specifies for IETF protocols; it is one of the ciphers of TLS, SSH and WireGuard, and it has had public analysis since 2008. The published attacks reach 7.5 of its 20 rounds, and each of them needs many keystream blocks of one key at inputs that the attacker chooses, 2^27 at the least. A key of GroovyChaCha makes 2^n keystream blocks at counters that follow each other, 256 at `medium`, 4 at `high` and one at `max`, 2^19 and 2^25 times fewer than the fewest of those attacks at `medium` and `high`, and none of them is seen alone. For the 20 rounds nothing cheaper than trying every key is known: about 2^256 work, about 2^128 on a quantum computer.

The key K has 512 bits, twice the key of ChaCha20, and every block of 64 bytes is under three ChaCha20 keys. With one key on such a block, a known block would test a guess of that key: about 2^256 work. With two keys, 512 bits of key on 512 bits of block, a known block fixes both up to about two candidates, and a meet-in-the-middle finds them with about 2^257 block functions and memory for 2^256 keystream blocks. With three keys, 768 bits of key on 512 bits of block, about 2^256 sets of three keys fit any block: at `max`, where a segment is one block, the same search finds a set that fits, and it is the set of the block with a chance of about 2^-256. What is left is the search for K, or for the tweak key of the file, from which the keys of its segments are made (@sec:rd-4-1): about 2^512 work either way, about 2^256 on a quantum computer. This takes ChaCha20 not to be a group: no single key gives the XOR of the keystream blocks of three keys. HMAC-SHA-512 is the hash function that fits a key of 512 bits: RFC 2104 asks for an HMAC key at least as long as the output of the hash, one output of 64 bytes is keys A and B of one segment, one more output gives key C to two segments, and the tag is 512 bits. [@sec:an-5; @sec:an-7-7], gives the reasoning and the counts.

At `medium` and `high` the three keys of a segment serve each of its 2^n blocks. From n = 1 on, two known blocks of one segment, 1024 bits, fix its 768 bits of key, and the meet-in-the-middle above finds them: about 2^512 steps, with 3 × 2^256 block functions and memory for 2^256 keystream blocks, or about 2^256 steps on a quantum computer with a memory that it addresses with a quantum state, and about 2^384 without one. That is the level of the search for K, and the keys it finds open the 2^n blocks of that segment of that file and nothing else: 16 KiB at `medium` and 256 bytes at `high`. [@sec:an-3-2; @sec:an-7-8], gives the reasoning and the counts.

ChaCha20 is specified in RFC 8439, an informational RFC of the IRTF; the construction around it has had no outside review.

## What the ChaCha20 layer does {#sec:rd-2-4}

A guess at the key is checked on the tag; the cipher is not run for it. The ChaCha20 layer is the only step between a plaintext block and its ciphertext block: the block is XORed with keystream made under the three keys of its segment. The keys of the segments are never written to a file; each one is used only as a ChaCha20 key of the blocks of its segment. The one HMAC value that a file holds is the tag at its end, and every file has its own MAC key.

The 2^512 of a key search comes from HMAC-SHA-512. The ChaCha20 layer does two things:

- **It is necessary.** HMAC output XORed onto the data before and after a keystream would cancel, and XORed onto the data alone it would be laid onto the plaintext. The output of HMAC has to go through the cipher, and it does so as its keys.
- **It keeps the HMAC values out of sight.** Someone who knows the plaintext sees the XOR of three keystream blocks and never a key of a segment, so an attack on HMAC-SHA-512 that needs its outputs has nothing to start from. Guessing a tag succeeds with a chance of 2^-512 per try; the generic forgery by an internal collision needs about 2^256 tagged messages under one MAC key, and a MAC key makes one tag. The tag carries all of the integrity: the cipher does not mix the bits of a block, so someone who knows a plaintext block and could make a changed file pass the tag could put a text of his choice in its place.

The salt has 256 bits, and two files of one key file share it with a chance of about 2^-193 for 2^32 files. They then share the MAC key and nothing else: the tweak key takes the three nonces and n as well, so the keys of their segments still differ. Two files share the keys of their segments only with the same salt, the same three nonces and the same level, a chance of about 2^-544 for a pair of files and an even chance near 2^272 files; their blocks would then have the same keystream, and the XOR of their plaintexts could be read without any work.

The counter of ChaCha20 is the number of the block, and it wraps after 2^32 blocks (256 GiB); every segment has its own keys and never crosses the wrap, so that no key meets one counter twice. Files are made by the owner's machine only.

Two segments of one file get the same key of one stream with an even chance only after about 2^128 segments, and even then their counters differ. After the wrap of the counter two blocks run ChaCha20 at the same nonce and counter under different keys, so no keystream repeats there either. The quantum attacks on tweaked constructions that find a hidden period (Simon's algorithm) need a secret value XORed onto an input that the attacker chooses, and the encryption to be run on a superposition of inputs. GroovyChaCha has no such value, because the keys of a segment are ChaCha20 keys and the message never enters the cipher, and there is no such access.

## What "slow" means {#sec:rd-2-5}

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 317 MB/s with a key file at `medium`, 240 MB/s at `high` and 133 MB/s at `max`, on a CPU with SHA-512 instructions, and about 212, 132 and 63 MB/s with the portable SHA-512 that a CPU without them runs | you. An attacker who guesses the key does not run the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: 9 SHA-512 compressions (4 for the MAC key, 5 for the tag) | the attacker |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.7 seconds with Argon2i, which is the default, and about 1.8 seconds with Argon2id | the attacker. It is what protects a phrase (@sec:rd-7) |

Measured on an Intel Core Ultra 7 265 under Linux, on one core (`taskset`), as the `ci` preset builds the program (AVX2 and the SHA-512 instructions), best of seven, on 2027-01-01:

| | `medium` (n = 8) | `high` (n = 2) | `max` (n = 0) |
|---|---|---|---|
| 1 MiB with a key file | 0.007 s to encrypt, 0.006 s to decrypt | 0.008 s to encrypt, 0.008 s to decrypt | 0.012 s to encrypt, 0.012 s to decrypt |
| 16 MiB with a key file | 0.053 s to encrypt and 0.046 s to decrypt, about 317 MB/s | 0.070 s and 0.063 s, about 240 MB/s | 0.126 s and 0.118 s, about 133 MB/s |
| 16 MiB with the portable SHA-512 code only (`-DGROOVYCHACHA_SHA512=OFF`), as on a CPU without the instructions | 0.079 s and 0.068 s, about 212 MB/s | 0.127 s and 0.118 s, about 132 MB/s | 0.268 s and 0.259 s, about 63 MB/s |
| 16 MiB with the portable ChaCha20 code only (`-DGROOVYCHACHA_SIMD=OFF`) | 0.112 s and 0.106 s, about 150 MB/s | 0.131 s and 0.122 s, about 128 MB/s | 0.185 s and 0.177 s, about 91 MB/s |
| 16 MiB with the portable code of both | 0.137 s and 0.129 s, about 122 MB/s | 0.185 s and 0.178 s, about 91 MB/s | 0.326 s and 0.319 s, about 51 MB/s |

| What | Figure |
|---|---|
| ChaCha20 keystream alone, into memory | 667 MB/s with the portable code, 3011 MB/s with AVX2 (the info line of `test_primitives`) |
| The compression of SHA-512 alone | about 645 MB/s with the portable code, about 5600 MB/s with the SHA-512 instructions (the info line of `test_primitives`) |
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.7 s |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s |
| Peak memory with a phrase | 2.0 GiB |
| File for a message of 1 byte | 205 bytes = 77 header + 64 block + 64 tag |

At `max` every block of 64 bytes takes three SHA-512 compressions for its keys and three ChaCha20 block functions, and the keys take more than half of the time. At `medium` the keys take three compressions for a segment, 3/256 of one for a block, and what is left sets the speed: the three block functions of every block, the half compression of SHA-512 that the tag takes for every block, and the reading and writing of the file. So there the vector code of ChaCha20 makes the program about 2.1 times faster and the SHA-512 instructions about 1.5 times. At `high` the keys take 3/4 of a compression for a block, more than the tag, and the two make the program about 1.9 and 1.8 times faster; at `max` about 1.5 and 2.1 times.

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 9 ms to a run on 1 MiB and about 13 ms to one on 16 MiB.
