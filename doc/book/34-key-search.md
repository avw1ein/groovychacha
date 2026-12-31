# Key search and the hash function {#ch:key-search}

## Key search {#sec:an-4}

With no partial-key test (@sec:an-3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | ChaCha20 | GroovyChaCha, key file, formats of 256 bits | GroovyChaCha, key file, formats 1.3.0 and 1.4.0 |
|---|---|---|---|
| Key bits | 256 | 256: $K$, the key of HMAC-SHA-256 | 512: $K$, the key of HMAC-SHA-512 |
| Guesses, classical | $2^{256}$ | $2^{256}$ | $2^{512}$ |
| Grover iterations | $2^{128}$ | $2^{128}$ | $2^{256}$ |
| Cost per guess or iteration | one block function | the tag check: HMAC-SHA-256 for the MAC key and over the file, 9 SHA-256 compressions for the smallest file (@sec:an-5-6). The cipher is not needed | the tag check: HMAC-SHA-512 for the MAC key and over the file, 9 SHA-512 compressions for the smallest file (@sec:an-5-7). The cipher is not needed |
| Data | a known keystream block | one file, any file made with the key file | one file, any file made with the key file |
| Memory | one state of 64 bytes | a SHA-256 state and a message block, a few hundred bytes | a SHA-512 state and a message block, a few hundred bytes |

The search for a 256-bit key is the reference of [NIST](#ref-nist-pqc)'s highest post-quantum category (category 5, defined by the key search on AES-256); GroovyChaCha with a key file of random keys stands at the same $2^{128}$ Grover iterations in the formats of 256 bits, and at $2^{256}$ in formats 1.3.0 and 1.4.0.

Where the quantum bound of the whole scheme lies, in the formats of 256 bits:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{128}$ iterations | Grover on 256 bits; every key of a file is an output of HMAC under $K$ (@sec:an-3) |
| The tweak key of a file | $2^{128}$ iterations | a 256-bit key; a guess is tested on one known plaintext block, with 4 SHA-256 compressions for $T_0$ and one ChaCha20 block function. It opens that one file |
| The ChaCha20 key of one block | $2^{128}$ iterations | a 256-bit key; a guess is tested on the known plaintext of that block, and the key opens no other block (@sec:an-7-1) |
| MAC key | $2^{128}$ iterations | a 256-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{128}$ iterations | by way of the MAC key: Grover on its 256 bits, with the tag of the file as the test. A guessed tag has no test that a quantum computer runs: the key holder's program judges it, one classical file at a time, $2^{256}$ tries. The classical forgery attacks and what they need are in @sec:an-6 |
| **Whole scheme, key file** | **about $2^{128}$** | every key of the format has 256 bits |

- This is a cost model of the keys and the tag, not a proof. The MAC key comes from the same secret as the tweaks, so the parts are not independent, and nobody else has reviewed the construction.
- In phrase mode the limit is the entropy of the phrase, halved by Grover (@sec:an-9).
- **Unicity.** The tag of a file gives 256 bits of constraint against the 256 bits of $K$, so beside the right $K$ about one wrong $K$ is expected to pass the tag of one file. Every known plaintext block gives 256 bits more, and so does the tag of a second file made with the same key file. One file with one known block decides $K$. In formats 1.3.0 and 1.4.0 the tag and a block give 512 bits each against the 512 bits of $K$, and the same holds.

In format 1.3.0:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{256}$ iterations | Grover on 512 bits; every key of a file is an output of HMAC under $K$ (@sec:an-3-4) |
| The tweak key of a file | $2^{256}$ iterations | a 512-bit key; a guess is tested on one known plaintext block, with 6 SHA-512 compressions for the three keys of block 0 and three ChaCha20 block functions. It opens that one file |
| The three ChaCha20 keys of one block | $2^{256}$ iterations for a triple that fits | 768 bits of key on a block of 512: about $2^{256}$ triples fit a known block, and the one found is that of the block with probability $2^{-256}$. The keys open no other block (@sec:an-7-7) |
| MAC key | $2^{256}$ iterations | a 512-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{256}$ iterations | by way of the MAC key, as in the formats of 256 bits; a guessed tag takes $2^{512}$ tries of the key holder's program |
| **Whole scheme, key file of eight keys** | **about $2^{256}$** | every key of the format has 512 bits, and the three keys of a block have 768 |

In format 1.4.0 the rows of format 1.3.0 hold, with the keys of a segment in the place of those of a block:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$, the tweak key of a file, the MAC key, tag forgery | as in format 1.3.0 | keys of 512 bits; a guess of the tweak key gives the keys of segment 0 with 6 SHA-512 compressions and is tested by three block functions on one known block. It opens that one file |
| The three ChaCha20 keys of one segment, $n = 0$ | $2^{256}$ iterations for a triple that fits | a segment is a block, as in format 1.3.0 |
| The three ChaCha20 keys of one segment, $n\ge 1$ | about $2^{256}$ iterations, with a table of $2^{256}$ keystream blocks in a quantum memory; about $2^{384}$ without it | two known blocks of the segment fix the triple, and a search over the pairs of keys B and C looks up the third in the table (@sec:an-7-8). The keys open the $2^n$ blocks of that segment and no other |
| **Whole scheme, key file of eight keys** | **about $2^{256}$** | every key of the format has 512 bits; the triple of a segment is found at no less than the iterations of the search for $K$ |

**Many keys at once.** A search machine that is given many keys, each used at the same input, finds one of them at about the cost of the search for one key divided by their number. The saving rests on one function for all the keys: keys that are used at inputs that do not overlap cannot be searched together ([Bernstein](#ref-bernstein-2005-brute), sections 2 and 4). In this format the test of every key has an input of its own, apart from the blocks of files that draw one nonce (the fourth row below), so $N$ targets share little of a guess, and a search for the first of $N$ keys costs about what the search for one costs:

| Targets | What keeps them apart | What a guess shares between them | Work for the first of them |
|---|---|---|---|
| $K$ of $N$ key files, with one smallest file of each | the salt, which is in every message under $K$ | the two key pads of HMAC under the guess: 2 of the 9 compressions | $2^{256}\cdot(7 + 2/N)$ compressions, against $2^{256}\cdot 9$ for one key file |
| The tweak keys of $N$ files of format 1.0.0, with a known first block of each | the nonce, which is in the input of ChaCha20 | the 4 compressions for $T_0$, whose message is the same in every file | $2^{256}$ block functions and $2^{256}\cdot 4/N$ compressions, against $2^{256}$ block functions and $2^{256}\cdot 4$ compressions for one file |
| The tweak keys of $N$ files of format 1.2.0, with a known first block of each | the nonce, and the salt, which is in the message of $T_0$ | the two key pads of HMAC under the guess: 2 of the 4 compressions for $T_0$ | $2^{256}$ block functions and $2^{256}\cdot(2 + 2/N)$ compressions |
| The ChaCha20 keys of $N$ known blocks | the counter within a file, the nonce between files | nothing, up to $2^{32}$ blocks of a file (@sec:an-7-5) and up to about $2^{44}$ files; beyond that, the blocks of files that draw one nonce share a call | $2^{256}$ block functions, as for one block; about $2^{256}/\delta$ with the factor $\delta$ of @sec:an-3-3, $2^{254.9}$ for $2^{64}$ files |
| $K$ of $N$ key files of eight keys, with one smallest file of each (format 1.3.0) | the salt, which is in every message under $K$ | the two key pads of HMAC-SHA-512 under the guess: 2 of the 9 compressions | $2^{512}\cdot(7 + 2/N)$ compressions of SHA-512, against $2^{512}\cdot 9$ for one key file |
| The tweak keys of $N$ files of format 1.3.0, with a known first block of each | the salt, which is in the messages of the keys of a block, and the three nonces, which are in the inputs of ChaCha20 | the two key pads of HMAC-SHA-512 under the guess: 2 of the 6 compressions for the keys of block 0 | $3\cdot 2^{512}$ block functions and $2^{512}\cdot(4 + 2/N)$ compressions |
| The keys of $N$ known blocks of format 1.3.0 | the counter within a file, the nonces between files | nothing that decides a block | not determined: about $2^{256}$ triples of keys fit any block, and a triple found is that of the block with probability $2^{-256}$ (@sec:an-7-7) |
| $K$ of $N$ key files of eight keys, or the tweak keys of $N$ files, of format 1.4.0 | as in format 1.3.0 | as in format 1.3.0; for the tweak keys 2 of the 6 compressions for the keys of segment 0 | as in format 1.3.0 |
| The keys of $N$ known segments of format 1.4.0, $n\ge 1$, with two known blocks of each | the counter of the first block of each segment within a file, the nonces between files | the tables of the meet-in-the-middle are those of one counter and one nonce of a stream: nothing, up to about $2^{44}$ files | about $2^{512}$ operations and a table of $2^{256}$ keystream blocks, as for one segment (@sec:an-7-8) |

$N$ files of one key file are one target: they have one $K$, and a guess is tested on any one of them. For the keys of the blocks, this count is part of the bound of @sec:an-3-2 in both formats, with the permutation of ChaCha20 taken as a random permutation; in format 1.2.0 it is part of that bound for the tweak keys too. @Sec:an-3-3 makes it part of a bound for the files of both formats of many key files, for $K$ and the MAC keys as well, with HMAC-SHA-256 taken as a keyed random function. In format 1.0.0 a call of the block function under the value that a guess of a tweak key gives is a guess of the key of the block as well: the searches of the second and the fourth row share their calls, which is the 2 of the factor $\omega$ of @sec:an-3-3. In formats 1.3.0 and 1.4.0 every message under $K$, under a MAC key and under a tweak key holds the salt of its file, and the bounds of [@sec:an-3-4; @sec:an-3-5] make the count of their rows part of a bound for any number of key files, with HMAC-SHA-512 taken as a keyed random function.

## The choice of x: why HMAC-SHA-256, and HMAC-SHA-512 in formats 1.3.0 and 1.4.0 {#sec:an-5}

Every key of a file, every tweak and the tag are outputs of one function, HMAC-SHA-$x$. This section sets out what the format asks of it and why $x = 256$ in the formats of 256 bits ([@sec:an-5-1; to @sec:an-5-6]), and why $x = 512$ in formats 1.3.0 and 1.4.0, whose key has 512 bits (@sec:an-5-7).

### Requirement 1: a key as long as the ChaCha20 key {#sec:an-5-1}

The formats of 256 bits encrypt with ChaCha20, whose key has 256 bits. The key $K$ of the format must therefore be at least as long: $|K|\ge 256$ bits. A shorter $K$ would cap every ChaCha20 key of a file at $|K|$ bits, because every key of a file is a function of $K$ and a search over $K$ finds them all. With $|K| = 256$ the key file of four keys of 16 hexadecimal digits and the 32 bytes of the output of Argon2 match the key of ChaCha20.

### Requirement 2: the quantum level of a 256-bit key {#sec:an-5-2}

Against a quantum computer, Grover's search over a 256-bit $K$ takes about $2^{128}$ evaluations, the level of [NIST](#ref-nist-pqc)'s category 5. 256 bits is therefore the smallest $K$ that does not fall below the 256-bit key of ChaCha20. A longer $K$ would raise the level of the search for $K$ above that of a ChaCha20 key, which the format cannot pass on: every block lies behind a ChaCha20 key of 256 bits, and behind a salt used twice (@sec:an-7-4) that key is searched in $2^{128}$ Grover iterations whatever $K$ is. Formats 1.3.0 and 1.4.0 pass a longer $K$ on, with three keys for every block or segment (@sec:an-5-7).

### Requirement 3: a key as long as the output of HMAC {#sec:an-5-3}

[RFC 2104](#ref-rfc-2104), section 3, says that the key of HMAC should be at least as long as the output $L$ of the hash function: shorter keys are strongly discouraged, because they would decrease the security strength of the function, and keys longer than $L$ are acceptable but do not significantly increase it. With $|K| = 256$ bits the fitting functions are those with $L = 256$: HMAC-SHA-256, or HMAC-SHA-512/256. HMAC-SHA-384 and HMAC-SHA-512 would ask for a key of 384 or 512 bits, and they would give tags of 48 or 64 bytes and outputs of which ChaCha20 can take 32 bytes as a key.

### Requirement 4: the tag {#sec:an-5-4}

The tag has $x$ bits. With $x = 256$:

- guessing a tag succeeds with probability $2^{-256}$ for each try, and every try needs the key holder's program to judge it;
- the generic forgery by an internal collision of HMAC needs about $2^{128}$ tagged messages under one MAC key ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995); @sec:an-6);
- every file has its own MAC key, because the salt enters it, and one tag.

The data of the forgery is $2^{128}$ tags under one key, and the format gives one. The work of guessing a tag is $2^{256}$ tries, each one a run of the key holder's program. The tag carries more here than in a scheme whose cipher diffuses: a ciphertext bit that is flipped flips the same plaintext bit, so the tag is the only guard against a targeted change (@sec:an-7-3).

### Requirement 5: one output, one use {#sec:an-5-5}

One output of HMAC-SHA-256 is 32 bytes: exactly one tweak, which is exactly one ChaCha20 key, which encrypts exactly one block of 32 bytes. No output is cut into pieces of different use. The mask of the length byte is the first byte of its output; the rest of that output is not used.

| | HMAC-SHA-256 | HMAC-SHA-512/256 | HMAC-SHA-384 | HMAC-SHA-512 |
|---|---|---|---|---|
| Output $L$ | 256 bits | 256 bits | 384 bits | 512 bits |
| Key that RFC 2104 asks for | 256 bits: $K$ as it is | 256 bits: $K$ as it is | 384 bits: more than a ChaCha20 key holds | 512 bits: more than a ChaCha20 key holds |
| Grover on that key | $2^{128}$, the level of a ChaCha20 key | $2^{128}$ | $2^{192}$, above what a ChaCha20 key passes on | $2^{256}$, above what a ChaCha20 key passes on |
| Tag | 32 bytes | 32 bytes | 48 bytes | 64 bytes |
| One output | one tweak: one ChaCha20 key | the same | one ChaCha20 key and 16 bytes without a use | two ChaCha20 keys |
| Test vectors of HMAC in [RFC 4231](#ref-rfc-4231) | yes | none | yes | yes |

### Conclusion: x = 256 {#sec:an-5-6}

The format uses HMAC-SHA-256, a key file of 256 bits, 256 bits of output of Argon2, a tweak of 256 bits and a tag of 32 bytes. Of the two functions that meet all five requirements, HMAC-SHA-256 is the one implemented; [RFC 4231](#ref-rfc-4231) gives test vectors for it. SHA-256 and HMAC-SHA-256 are implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104) in `src/sha256.cpp`, and they are checked against the examples of FIPS 180-4 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**. SHA-512 and HMAC-SHA-512 serve formats 1.3.0 and 1.4.0 (@sec:an-5-7).

**The cost of one guess of a key file.** A key of 32 bytes fills half a block of SHA-256, so HMAC uses it as it is. Testing a guess of $K$ on the smallest file takes exactly 9 compressions of SHA-256:

| Step | Compressions |
|---|---|
| HMAC under $K$: the inner and the outer key pad | 2 |
| the message `GroovyChaCha N mac` (N the format, 1.2.0 or 1.0.0) and the salt, 38 bytes, with the padding of SHA-256 one block | 1 |
| the outer hash over the inner digest of 32 bytes | 1 |
| HMAC under the MAC key: the two key pads | 2 |
| header and one block, 68 bytes, with the padding two blocks | 2 |
| the outer hash | 1 |
| **Total** | **9** |

The count follows `Hmac256` in `src/sha256.cpp`, `derive_keys` in `src/keys.cpp` and `unseal` in `src/container.cpp`: the constructor of `Hmac256` absorbs each key pad in one compression, `mac` finishes the inner hash over the message and the outer hash over the digest, and a guess needs the MAC key and the tag and neither the tweak key nor the mask. The tag of a longer file takes one more compression for every 64 bytes, that is for every two blocks. No time for one guess is measured. Memory: one SHA-256 state of 32 bytes and one block of 64 bytes.

### Formats 1.3.0 and 1.4.0: x = 512 {#sec:an-5-7}

Format 1.3.0 has a key $K$ of 512 bits, and the five requirements give HMAC-SHA-512, the last column of the table of @sec:an-5-5:

1. **A key as long as the keys behind a block.** A block of format 1.3.0 lies behind three ChaCha20 keys of its own, 768 bits, which the block does not determine (@sec:an-7-7), so no ChaCha20 key caps a $K$ of 512 bits: the cheapest search is that over $K$ or over a tweak key, $2^{512}$ guesses. The key file of eight keys of 16 hexadecimal digits and the 64 bytes of the output of Argon2 give the 512 bits.
2. **The quantum level of a 512-bit key.** Grover's search over $K$ takes about $2^{256}$ iterations, as that over a tweak key does. A salt used twice does not lower it: the two files still have tweak keys of their own unless their three nonces are equal as well (@sec:an-7-7).
3. **A key as long as the output of HMAC.** RFC 2104 asks for a key at least as long as the output, 512 bits for HMAC-SHA-512. $K$, the tweak key and the MAC key have 64 bytes, half a block of SHA-512, so HMAC uses them as they are; the tweak key and the MAC key are whole outputs.
4. **The tag.** The tag has 64 bytes: a guess succeeds with probability $2^{-512}$ for each try, the generic forgery by an internal collision needs about $2^{256}$ tagged messages under one MAC key (@sec:an-6), and every file has its own MAC key, because the salt enters it, and one tag.
5. **One output, one use.** One output of HMAC-SHA-512 is 64 bytes: the tweak key, the MAC key, keys A and B of one block, or key C of the two blocks of a pair. Every output is cut, where it is cut, into keys of one use, and every bit of it is a key bit. The mask of the length byte is the first byte of its output; the rest of that output is not used.

Every message of format 1.3.0 under HMAC-SHA-512 has at most 92 bytes, and with the padding of SHA-512 it fits one block of 128 bytes, which leaves room for 111 bytes. HMAC-SHA-384 and HMAC-SHA-512/256 give outputs of 48 and 32 bytes and ask for keys of 384 and 256 bits, shorter than $K$. SHA-512 and HMAC-SHA-512 in `src/sha512.cpp` are those of SillyDES 5.3.7, a program of the same author, implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104); they are checked against the examples of FIPS 180-4 for SHA-512 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**.

**The cost of one guess of a key file of eight keys.** Testing a guess of $K$ on the smallest file takes exactly 9 compressions of SHA-512:

| Step | Compressions |
|---|---|
| HMAC under $K$: the inner and the outer key pad | 2 |
| the message `GroovyChaCha 1.3.0 mac` and the salt, 54 bytes, with the padding of SHA-512 one block | 1 |
| the outer hash over the inner digest of 64 bytes | 1 |
| HMAC under the MAC key: the two key pads | 2 |
| header and one block, 140 bytes, with the padding two blocks | 2 |
| the outer hash | 1 |
| **Total** | **9** |

The count follows `Hmac512` in `src/sha512.cpp`, `derive_keys_130` in `src/keys.cpp` and `unseal` in `src/container.cpp`, as for the formats of 256 bits. The tag of a longer file takes one more compression for every 128 bytes, that is for every two blocks. Memory: one SHA-512 state of 64 bytes and one block of 128 bytes. A whole file of $n$ blocks takes $13 + 2n + 2\lceil n/2\rceil + \lceil (93+64n)/128\rceil$ compressions of SHA-512 and $3n$ block functions (@sec:an-13).

**Format 1.4.0** has the $K$, the HMAC-SHA-512, the tag and the derivation of format 1.3.0, and the five requirements hold for it with these changes:

- **Requirement 1, a key as long as the keys behind a block.** A block lies behind the three keys of its segment, 768 bits. From $n = 1$ on, two known blocks of a segment fix them (@sec:an-7-8), and the search for them is a meet-in-the-middle of about $2^{512}$ operations with $2^{256}$ keystream blocks of memory: no search below $K$ costs less work than the search over $K$, $2^{512}$ guesses.
- **Requirement 2, the quantum level.** Grover's search over $K$ takes about $2^{256}$ iterations, and the search for the keys of a segment about as many, with a table of $2^{256}$ keystream blocks in a quantum memory (@sec:an-7-8).
- **Requirement 5, one output, one use.** One output gives keys A and B of a segment, or key C of the two segments of a pair, and every bit of it is a key bit. The keys of a segment serve its $2^n$ blocks, at counters that follow each other, as one key serves the blocks of a message in the standard use of ChaCha20.

Requirements 3 and 4 are those of format 1.3.0. Every message under HMAC-SHA-512 has at most 93 bytes, the message of the tweak key with $n$, and fits one block of SHA-512 with its padding. A guess of $K$ on the smallest file takes the 9 compressions of the table above: the header and one block have 141 bytes, two blocks with the padding. The count follows `derive_keys_140` in `src/keys.cpp` and `unseal` in `src/container.cpp`. A whole file of $N$ blocks in $S = \lceil N/2^n\rceil$ segments takes $13 + 2S + 2\lceil S/2\rceil + \lceil (94+64N)/128\rceil$ compressions of SHA-512 and $3N$ block functions (@sec:an-13).
