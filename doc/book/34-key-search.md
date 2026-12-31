# Key search and the hash function {#ch:key-search}

## Key search {#sec:an-4}

With no partial-key test (@sec:an-3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | ChaCha20 | GroovyChaCha, key file |
|---|---|---|
| Key bits | 256 | 512: $K$, the key of HMAC-SHA-512 |
| Guesses, classical | $2^{256}$ | $2^{512}$ |
| Grover iterations | $2^{128}$ | $2^{256}$ |
| Cost per guess or iteration | one block function | the tag check: HMAC-SHA-512 for the MAC key and over the file, 9 SHA-512 compressions for the smallest file (@sec:an-5-7). The cipher is not needed |
| Data | a known keystream block | one file, any file made with the key file |
| Memory | one state of 64 bytes | a SHA-512 state and a message block, a few hundred bytes |

The search for a 256-bit key is the reference of [NIST](#ref-nist-pqc)'s highest post-quantum category (category 5, defined by the key search on AES-256), at $2^{128}$ Grover iterations; GroovyChaCha with a key file of random keys stands at $2^{256}$.

Where the quantum bound of the whole scheme lies:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{256}$ iterations | Grover on 512 bits; every key of a file is an output of HMAC under $K$ (@sec:an-3) |
| The tweak key of a file | $2^{256}$ iterations | a 512-bit key; a guess is tested on one known plaintext block, with 6 SHA-512 compressions for the three keys of segment 0 and three ChaCha20 block functions. It opens that one file |
| The three ChaCha20 keys of one segment, $n = 0$ | $2^{256}$ iterations for a triple that fits | 768 bits of key on a block of 512: about $2^{256}$ triples fit a known block, and the one found is that of the block with probability $2^{-256}$. The keys open no other block (@sec:an-7-7) |
| The three ChaCha20 keys of one segment, $n\ge 1$ | about $2^{256}$ iterations, with a table of $2^{256}$ keystream blocks in a quantum memory; about $2^{384}$ without it | two known blocks of the segment fix the triple, and a search over the pairs of keys B and C looks up the third in the table (@sec:an-7-8). The keys open the $2^n$ blocks of that segment and no other |
| MAC key | $2^{256}$ iterations | a 512-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{256}$ iterations | by way of the MAC key: Grover on its 512 bits, with the tag of the file as the test. A guessed tag has no test that a quantum computer runs: the key holder's program judges it, one classical file at a time, $2^{512}$ tries. The classical forgery attacks and what they need are in @sec:an-6 |
| **Whole scheme, key file** | **about $2^{256}$** | every key of the format has 512 bits, and the triple of a segment is found at no less than the iterations of the search for $K$ |

- This is a cost model of the keys and the tag, not a proof. The MAC key comes from the same secret as the keys of the segments, so the parts are not independent, and nobody else has reviewed the construction.
- In phrase mode the limit is the entropy of the phrase, halved by Grover (@sec:an-9).
- **Unicity.** The tag of a file gives 512 bits of constraint against the 512 bits of $K$, so beside the right $K$ about one wrong $K$ is expected to pass the tag of one file. Every known plaintext block gives 512 bits more, and so does the tag of a second file made with the same key file. One file with one known block decides $K$.

**Many keys at once.** A search machine that is given many keys, each used at the same input, finds one of them at about the cost of the search for one key divided by their number. The saving rests on one function for all the keys: keys that are used at inputs that do not overlap cannot be searched together ([Bernstein](#ref-bernstein-2005-brute), sections 2 and 4). In this format the test of every key has an input of its own, apart from the segments of files that draw one nonce (the last row below), so $N$ targets share little of a guess, and a search for the first of $N$ keys costs about what the search for one costs:

| Targets | What keeps them apart | What a guess shares between them | Work for the first of them |
|---|---|---|---|
| $K$ of $N$ key files, with one smallest file of each | the salt, which is in every message under $K$ | the two key pads of HMAC-SHA-512 under the guess: 2 of the 9 compressions | $2^{512}\cdot(7 + 2/N)$ compressions of SHA-512, against $2^{512}\cdot 9$ for one key file |
| The tweak keys of $N$ files, with a known first block of each | the salt, which is in the messages of the keys of a segment, and the three nonces, which are in the inputs of ChaCha20 | the two key pads of HMAC-SHA-512 under the guess: 2 of the 6 compressions for the keys of segment 0 | $3\cdot 2^{512}$ block functions and $2^{512}\cdot(4 + 2/N)$ compressions |
| The keys of $N$ known blocks, $n = 0$ | the counter within a file, the nonces between files | nothing that decides a block | not determined: about $2^{256}$ triples of keys fit any block, and a triple found is that of the block with probability $2^{-256}$ (@sec:an-7-7) |
| The keys of $N$ known segments, $n\ge 1$, with two known blocks of each | the counter of the first block of each segment within a file, the nonces between files | the tables of the meet-in-the-middle are those of one counter and one nonce of a stream: nothing, up to $2^{32}$ blocks of a file (@sec:an-7-5) and up to about $2^{44}$ files; beyond that, the segments of files that draw one nonce share a table | about $2^{512}$ operations and a table of $2^{256}$ keystream blocks, as for one segment (@sec:an-7-8) |

$N$ files of one key file are one target: they have one $K$, and a guess is tested on any one of them. Every message under $K$, under a MAC key and under a tweak key holds the salt of its file, and the bound of @sec:an-3-2 makes the count of these rows part of a bound for any number of key files, with HMAC-SHA-512 taken as a keyed random function and the permutation of ChaCha20 as a random permutation.

## The choice of x: why HMAC-SHA-512 {#sec:an-5}

Every key of a file and the tag are outputs of one function, HMAC-SHA-$x$. This section sets out what the format asks of it ([@sec:an-5-1; to @sec:an-5-5]) and why $x = 512$ (@sec:an-5-6), and counts what a guess of $K$ and a whole file cost in compressions of SHA-512 (@sec:an-5-7).

### Requirement 1: a key as long as the keys behind a block {#sec:an-5-1}

The format encrypts with ChaCha20, whose key has 256 bits, and a block lies behind the three keys of its segment, 768 bits. The key $K$ of the format must be at least as long as the cheapest search below it allows: a shorter $K$ would cap every key of a file at $|K|$ bits, because every key of a file is a function of $K$ and a search over $K$ finds them all. At $n = 0$ a block of 512 bits does not determine the three keys of its segment (@sec:an-7-7). From $n = 1$ on two known blocks of a segment fix them, and the search for them is a meet-in-the-middle of about $2^{512}$ operations with $2^{256}$ keystream blocks of memory (@sec:an-7-8). No search below $K$ costs less work than $2^{512}$, so a $K$ of 512 bits is passed on. The key file of eight keys of 16 hexadecimal digits and the 64 bytes of the output of Argon2 give the 512 bits.

### Requirement 2: the quantum level of a 512-bit key {#sec:an-5-2}

Against a quantum computer, Grover's search over a 512-bit $K$ takes about $2^{256}$ iterations, the square of the $2^{128}$ of [NIST](#ref-nist-pqc)'s category 5. The search over a tweak key or a MAC key takes as many. The search for the keys of a segment from $n = 1$ on takes about as many with a table of $2^{256}$ keystream blocks in a quantum memory, and about $2^{384}$ without one (@sec:an-7-8). A salt used twice does not lower it: the two files still have tweak keys of their own unless their $n$ and their three nonces are equal as well (@sec:an-7-4).

### Requirement 3: a key as long as the output of HMAC {#sec:an-5-3}

[RFC 2104](#ref-rfc-2104), section 3, says that the key of HMAC should be at least as long as the output $L$ of the hash function: shorter keys are strongly discouraged, because they would decrease the security strength of the function, and keys longer than $L$ are acceptable but do not significantly increase it. With $|K| = 512$ bits the fitting function is one with $L = 512$: HMAC-SHA-512. HMAC-SHA-384 and HMAC-SHA-512/256 give outputs of 48 and 32 bytes, and the tweak key and the MAC key, which are whole outputs, would be shorter than $K$. $K$, the tweak key and the MAC key have 64 bytes, half a block of SHA-512, so HMAC uses them as they are.

### Requirement 4: the tag {#sec:an-5-4}

The tag has $x$ bits. With $x = 512$:

- guessing a tag succeeds with probability $2^{-512}$ for each try, and every try needs the key holder's program to judge it;
- the generic forgery by an internal collision of HMAC needs about $2^{256}$ tagged messages under one MAC key ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995); @sec:an-6);
- every file has its own MAC key, because the salt enters it, and one tag.

The data of the forgery is $2^{256}$ tags under one key, and the format gives one. The work of guessing a tag is $2^{512}$ tries, each one a run of the key holder's program. The tag carries more here than in a scheme whose cipher diffuses: a ciphertext bit that is flipped flips the same plaintext bit, so the tag is the only guard against a targeted change (@sec:an-7-3).

### Requirement 5: one output, one use {#sec:an-5-5}

One output of HMAC-SHA-512 is 64 bytes: the tweak key, the MAC key, keys A and B of one segment, or key C of the two segments of a pair. Every output is cut, where it is cut, into keys of one use, and every bit of it is a key bit. The keys of a segment serve its $2^n$ blocks, at counters that follow each other, as one key serves the blocks of a message in the standard use of ChaCha20. The mask of the length byte is the first byte of its output; the rest of that output is not used.

| | HMAC-SHA-256 | HMAC-SHA-512/256 | HMAC-SHA-384 | HMAC-SHA-512 |
|---|---|---|---|---|
| Output $L$ | 256 bits | 256 bits | 384 bits | 512 bits |
| Key that RFC 2104 asks for | 256 bits: half of $K$ would do | 256 bits: half of $K$ would do | 384 bits: three quarters of $K$ would do | 512 bits: $K$ as it is |
| Grover on a tweak key or a MAC key | $2^{128}$, below the search for $K$ | $2^{128}$ | $2^{192}$, below the search for $K$ | $2^{256}$, the level of the search for $K$ |
| Tag | 32 bytes | 32 bytes | 48 bytes | 64 bytes |
| One output | one ChaCha20 key | the same | one ChaCha20 key and 16 bytes without a use | two ChaCha20 keys: keys A and B of a segment, or key C of the two segments of a pair |
| Test vectors of HMAC in [RFC 4231](#ref-rfc-4231) | yes | none | yes | yes |

### Conclusion: x = 512 {#sec:an-5-6}

The format uses HMAC-SHA-512, a key file of 512 bits, 512 bits of output of Argon2, a tweak key and a MAC key of 512 bits, three keys of 256 bits for every segment and a tag of 64 bytes. HMAC-SHA-512 is the one function of the table that meets all five requirements, and [RFC 4231](#ref-rfc-4231) gives test vectors for it. Every message of the format under HMAC-SHA-512 has at most 93 bytes, and with the padding of SHA-512 it fits one block of 128 bytes, which leaves room for 111 bytes. SHA-512 and HMAC-SHA-512 in `src/sha512.cpp` are those of SillyDES 5.3.7, a program of the same author, implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104); they are checked against the examples of FIPS 180-4 for SHA-512 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**.

### The cost of a guess and of a file {#sec:an-5-7}

**One guess of a key file.** A key of 64 bytes fills half a block of SHA-512, so HMAC uses it as it is. Testing a guess of $K$ on the smallest file takes exactly 9 compressions of SHA-512:

| Step | Compressions |
|---|---|
| HMAC under $K$: the inner and the outer key pad | 2 |
| the message `GroovyChaCha 1.4.0 mac` and the salt, 54 bytes, with the padding of SHA-512 one block | 1 |
| the outer hash over the inner digest of 64 bytes | 1 |
| HMAC under the MAC key: the two key pads | 2 |
| header and one block, 141 bytes, with the padding two blocks | 2 |
| the outer hash | 1 |
| **Total** | **9** |

The count follows `Hmac512` in `src/sha512.cpp`, `derive_keys` in `src/keys.cpp` and `unseal` in `src/container.cpp`: the constructor of `Hmac512` absorbs each key pad in one compression, `mac` finishes the inner hash over the message and the outer hash over the digest, and a guess needs the MAC key and the tag and neither the tweak key nor the mask. The tag of a longer file takes one more compression for every 128 bytes, that is for every two blocks. No time for one guess is measured. Memory: one SHA-512 state of 64 bytes and one block of 128 bytes.

**A whole file.** A file of $N$ blocks in $S = \lceil N/2^n\rceil$ segments takes $3N$ block functions and $13 + 2S + 2\lceil S/2\rceil + \lceil (94+64N)/128\rceil$ compressions of SHA-512 (@sec:an-13): for a block, three block functions, about half a compression for the tag and $3/2^n$ for the keys, $0.51$ compressions in all at `medium`, $0.59$ at `high` and $3.5$ at `max`.
