# Attacks {#ch:attacks}

## Attacks on HMAC-SHA-256 and HMAC-SHA-512 {#sec:an-6}

A guess of $K$ is tested on the tag (@sec:an-4), and every key and every tweak of a file is an output of HMAC-SHA-256, in formats 1.3.0 and 1.4.0 of HMAC-SHA-512. This section says what the scheme gives an attacker of HMAC-SHA-256 to work with, which attacks on it are published, and what each of them needs; the last part of the section does the same for HMAC-SHA-512 in formats 1.3.0 and 1.4.0. The generic results are those of the papers named, for HMAC with a hash function whose chaining state has $l$ bits and whose output has $n$ bits; for SHA-256, $l = n = 256$, and for SHA-512, $l = n = 512$.

**What an attacker has.** HMAC-SHA-256 runs under three keys, each of 32 bytes, less than the block of 64 bytes of SHA-256, so each is used as it is.

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | three for a file: the tweak key, the MAC key and the mask of the length byte | one for every block of the file | one for a file |
| Input | a label and the salt: 38 or 40 bytes | a label and a block number: 32 bytes | header and ciphertext: 68 bytes or more |
| Who chooses the input | nobody: the labels are fixed and the salt is random | nobody: the label is fixed and the number is that of the block | nobody: at offset 8 it holds the random salt and nonce, 224 bits, and then ciphertext |
| Output | never visible: two outputs are used as keys, and the mask is XORed onto a byte inside the encrypted last block | never visible: every tweak is the key of a ChaCha20 instance, and an attacker sees keystream of it at most (@sec:an-7-1) | the tag, visible |
| Files under one key | key file: every file made with that key file. Phrase: one, because the salt enters Argon2 | one, because the salt enters the tweak key | one, because the salt enters the MAC key |

An attacker therefore has tags, one for each file, on messages that nobody chose, and no other output. Having plaintext of his choice encrypted does not change that: salt and nonce are drawn inside the sealing routine, and every ciphertext block is the plaintext XORed with keystream under a key that he does not know (@sec:an-3).

**Generic attacks.** These hold for HMAC with any hash function of the same construction.

| Attack | Work | Data | Memory | Gives |
|---|---|---|---|---|
| Key search (@sec:an-4) | $2^{256}$ guesses; $2^{128}$ Grover iterations | one file | a few hundred bytes | the key |
| Guessing a tag | one success in $2^{256}$ tries | every try is judged by the key holder's program | none | one accepted file |
| Collision in the chaining state ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995), CRYPTO 1995) | the collision search over the data | $\sqrt2\cdot 2^{l/2}$, about $2^{128.5}$, tagged messages under one MAC key; then a few tags on messages of the attacker's choice | the tags of the data, about $2^{133}$ bytes, for the collision search | a valid tag on a message that the key holder did not tag |
| Selective forgery ([Guo, Peyrin, Sasaki and Wang](#ref-guo-2014), CRYPTO 2014) | about $2^{l/2} = 2^{128}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | a valid tag on a message that the attacker named beforehand |
| State recovery, and telling HMAC-SHA-256 from HMAC with an ideal compression function ([Leurent, Peyrin and Wang](#ref-leurent-peyrin-wang-2013), ASIACRYPT 2013; ePrint 2014/406) | about $2^{l/2} = 2^{128}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | the chaining state after a message |
| Universal forgery ([Guo et al.](#ref-guo-2014)) | about $2^{3l/4} = 2^{192}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | a valid tag on a message that someone else chose |
| Internal keys from a table ([Guo et al.](#ref-guo-2014)) | a table that takes $2^{l} = 2^{256}$ work once; then about $2^{2l/3} \approx 2^{171}$ for the outer and $2^{3l/4} = 2^{192}$ for the inner key of each MAC key | tags on chosen messages under one MAC key | the table | the two internal keys of one MAC key, with which tags can be computed |
| The same with short messages ([Dinur and Leurent](#ref-dinur-leurent-2014), CRYPTO 2014; ePrint 2014/441) | above $2^{l/2}$ and below $2^{l}$, by a trade-off with the length of the messages | tags on chosen messages under one MAC key | not worked out here | state recovery and universal forgery for hash functions that limit the length of a message. SHA-256 limits it to $2^{64}$ bits |
| Related keys ([Peyrin, Sasaki and Wang](#ref-peyrin-sasaki-wang-2012), ASIACRYPT 2012; ePrint 2012/684) | about $2^{n/2} = 2^{128}$ queries | a key as long as the block of the hash function, and tags under a second key in a fixed relation to the first | not worked out here | a distinguisher and forgeries |
| Superposition queries ([Hosoyamada and Iwata](#ref-hosoyamada-iwata-2021), CRYPTO 2021; ePrint 2021/774) | about $2^{n/3}\approx 2^{85}$ quantum queries, proven tight with the compression function as a random oracle | the keyed function as a quantum oracle (Q2) | quantum memory for the queries | tells HMAC from a random function |

**How they meet the scheme.**

- **Number of tags.** Up to the birthday bound, $2^{l/2}$ queries, HMAC is proven to be a pseudorandom function if the compression function of the hash is one ([Bellare](#ref-bellare-2006), CRYPTO 2006, ePrint 2006/043; [Gaži, Pietrzak and Rybár](#ref-gazi-pietrzak-rybar-2014), CRYPTO 2014, ePrint 2014/578, with a bound that they show to be tight). **Every classical attack in the table below the first two rows therefore needs tagged messages that add up to about $2^{128}$ blocks of SHA-256 or more under one MAC key, $2^{134}$ bytes.** A MAC key of this format tags one file. Among $2^{64}$ files of any length two equal tags occur with probability about $2^{-129}$.
- **Chosen messages.** Each of the same attacks also needs tags on messages that the attacker put together. The scheme makes no such tag. A message under the MAC key holds the random salt and nonce, 224 bits, so a given message comes out of the sealing routine with probability at most $2^{-224}$ per file.
- **Known messages alone.** Two files with equal tags would show a collision and no more. A file joined from the head of one file and the tail of another has a valid tag when the chaining states of the two agree at the joint, and they are under different MAC keys. That has probability about $2^{-256}$ and cannot be seen from outside, so it is a guess of the same kind as guessing the tag.
- **Under $K$ and the tweak key.** All of these attacks work from tags. Under $K$ and under the tweak key no output is visible, so they have nothing to work from (@sec:an-7-1).
- **Related keys.** The keys have 32 bytes and the block of SHA-256 has 64, and no key of the scheme stands in a fixed relation to another.
- **Quantum attackers.** Files are classical data, so the setting is Q1 and no quantum oracle exists. [Song and Yun](#ref-song-yun-2017) (CRYPTO 2017) prove that HMAC is a pseudorandom function against quantum queries as well if the compression function is one. What remains is Grover on the key, $2^{128}$ iterations (@sec:an-4).
- **What a forgery would be worth.** None of the forgery attacks gives $K$ or a plaintext. The MAC key is an output of HMAC under $K$, so finding $K$ from it is the key search again. A forger could have ciphertext of his making decrypted by the key holder, which the tag check otherwise prevents; with a stream cipher that includes a known plaintext block changed into a text of the forger's choice (@sec:an-7-3).

**SHA-256 itself.** [SHA-256](#ref-fips-180-4) has 64 steps. The published attacks on the hash function reach:

| Attack | Steps of 64 | Work, data and memory |
|---|---|---|
| Collision | 31 in practice ([Li, Liu, Wang, Dong and Sun](#ref-li-2024-31), ASIACRYPT 2024; before it [Li, Liu and Wang](#ref-li-liu-wang-2024), EUROCRYPT 2024, with $2^{49.8}$ time and $2^{48}$ memory) | no key and no oracle: a collision of the unkeyed function |
| Semi-free-start collision, with an initial value of the attacker's choice | 39 in practice ([Li, Liu and Wang](#ref-li-liu-wang-2024)) | the same |
| Collision with a quantum computer | 38 ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021), CRYPTO 2021; ePrint 2021/292) | the same |
| Preimage | 45, at $2^{255.5}$; 52 for the compression function alone ([Khovratovich, Rechberger and Savelieva](#ref-khovratovich-2012), FSE 2012) | the same |

The proofs named above ask of the compression function that it is a pseudorandom function. They do not ask that collisions are hard to find ([Bellare, 2006](#ref-bellare-2006)), and a collision of reduced SHA-256 needs no key. No attack on HMAC-SHA-256 with the full hash function that costs less than the generic ones is known here.

**Beside the mathematics.**

- **A phrase.** In phrase mode a guess of the phrase is tested on the tag after one run of Argon2. The tag is only the test; the cost is that of the phrase (@sec:an-9).
- **Measurements of the machine.** [Lecomte, Maillard, Moran, Renault and Smith](#ref-lecomte-2026) (TCHES 2026; ePrint 2026/2071) describe a key recovery for HMAC-SHA-256 from side-channel measurements that needs neither control nor knowledge of the input, and evaluate it with an electromagnetic probe on a microcontroller. Such an attack needs a probe at the processor while it computes. The SHA-256 of this program (`src/sha256.cpp`) is checked against [RFC 4231](#ref-rfc-4231) and for branches and memory addresses that depend on a secret (@sec:an-8-3). Those checks do not cover power or electromagnetic measurements.

**Taken together.** The cheapest published attack on HMAC-SHA-256 that reaches the content of a file is the key search of @sec:an-4: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file and a few hundred bytes of memory. Everything published below that figure is a forgery or a distinguisher. **It needs tagged messages of about $2^{128}$ SHA-256 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The format gives one tag per MAC key, on a message that nobody can choose.**

**Format 1.3.0: HMAC-SHA-512.** HMAC-SHA-512 runs under three keys, each of 64 bytes, less than the block of 128 bytes of SHA-512, so each is used as it is.

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | three for a file: the tweak key, the MAC key and the mask of the length byte | one for every block, for keys A and B, and one for every pair of blocks, for key C | one for a file |
| Input | a label and the salt, 54 bytes; with the three nonces, 92 bytes | a label, the salt and the number of a block or of a pair: 67 or 66 bytes | header and ciphertext: 140 bytes or more |
| Who chooses the input | nobody: the labels are fixed, and the salt and the nonces are random | nobody: the label is fixed, the salt is random and the number is that of the block or the pair | nobody: at offset 8 it holds the random salt and nonces, 544 bits, and then ciphertext |
| Output | never visible: two outputs are used as keys, and the mask is XORed onto a byte inside the encrypted last block | never visible: every output gives the keys of ChaCha20 instances, and a file shows their keystream only XORed in threes (@sec:an-7-7) | the tag, visible |
| Files under one key | key file: every file made with that key file. Phrase: one, because the salt enters Argon2 | one, because the salt and the nonces enter the tweak key | one, because the salt enters the MAC key |

The generic attacks with $l = n = 512$:

| Attack | Work | Data | Memory | Gives |
|---|---|---|---|---|
| Key search (@sec:an-4) | $2^{512}$ guesses; $2^{256}$ Grover iterations | one file | a few hundred bytes | the key |
| Guessing a tag | one success in $2^{512}$ tries | every try is judged by the key holder's program | none | one accepted file |
| Collision in the chaining state ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995)) | the collision search over the data | $\sqrt2\cdot 2^{256}$, about $2^{256.5}$, tagged messages under one MAC key; then a few tags on messages of the attacker's choice | the tags of the data, about $2^{262}$ bytes | a valid tag on a message that the key holder did not tag |
| Selective forgery, state recovery and telling HMAC-SHA-512 from HMAC with an ideal compression function ([Guo et al.](#ref-guo-2014), [Leurent, Peyrin and Wang](#ref-leurent-peyrin-wang-2013)) | about $2^{l/2} = 2^{256}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | as for HMAC-SHA-256 |
| Universal forgery ([Guo et al.](#ref-guo-2014)) | about $2^{3l/4} = 2^{384}$ computations | tags on chosen messages under one MAC key | not worked out here; no more than the work | a valid tag on a message that someone else chose |
| Internal keys from a table ([Guo et al.](#ref-guo-2014)) | a table that takes $2^{l} = 2^{512}$ work once; then about $2^{2l/3}\approx 2^{341}$ for the outer and $2^{3l/4} = 2^{384}$ for the inner key of each MAC key | tags on chosen messages under one MAC key | the table | the two internal keys of one MAC key |
| The same with short messages ([Dinur and Leurent](#ref-dinur-leurent-2014)) | above $2^{l/2}$ and below $2^{l}$, by a trade-off with the length of the messages | tags on chosen messages under one MAC key | not worked out here | state recovery and universal forgery. SHA-512 limits a message to $2^{128}$ bits |
| Related keys ([Peyrin, Sasaki and Wang](#ref-peyrin-sasaki-wang-2012)) | about $2^{n/2} = 2^{256}$ queries | a key as long as the block of the hash function, 128 bytes, and tags under a second key in a fixed relation to the first | not worked out here | a distinguisher and forgeries |
| Superposition queries ([Hosoyamada and Iwata](#ref-hosoyamada-iwata-2021)) | about $2^{n/3}\approx 2^{171}$ quantum queries | the keyed function as a quantum oracle (Q2) | quantum memory for the queries | tells HMAC from a random function |

**Format 1.4.0** runs HMAC-SHA-512 under the same three keys, of 64 bytes each. What changes is in the column of the tweak key and the inputs:

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | three for a file | one for every segment, for keys A and B, and one for every pair of segments, for key C | one for a file |
| Input | a label and the salt, 54 bytes; with $n$ and the three nonces, 93 bytes | a label, the salt and the number of a segment or of a pair: 69 or 68 bytes | header and ciphertext: 141 bytes or more, with the random salt and nonces at offset 9 |
| Files under one key | as in format 1.3.0 | one, because $n$, the salt and the nonces enter the tweak key | as in format 1.3.0 |

Nobody chooses an input, no output is visible but the tag, and every MAC key tags one file, as in format 1.3.0.

They meet formats 1.3.0 and 1.4.0 as those on HMAC-SHA-256 meet the formats of 256 bits, at the square of their figures:

- **Number of tags.** Every classical attack below the first two rows needs tagged messages that add up to about $2^{256}$ blocks of SHA-512 or more under one MAC key, $2^{263}$ bytes. A MAC key of formats 1.3.0 and 1.4.0 tags one file.
- **Chosen messages.** A message under the MAC key holds the random salt and nonces, 544 bits, so a given message comes out of the sealing routine with probability about $2^{-544}$ per file.
- **Under $K$ and the tweak key** no output is visible. The keys of 64 bytes are half a block of SHA-512, and no key of the format stands in a fixed relation to another.
- **Quantum attackers.** The setting is Q1, and what remains is Grover on the key, $2^{256}$ iterations (@sec:an-4).

**SHA-512 itself.** [SHA-512](#ref-fips-180-4) has 80 steps. The published collision attacks on the hash function reach 28 steps in practice and 31 in theory ([Li, Liu and Wang](#ref-li-liu-wang-2024)), and 39 steps with a quantum computer ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021)); neither needs a key or an oracle. Preimage attacks on reduced SHA-512 are published as well; their figures are not given here, since they are not checked here. As for SHA-256, the proofs ask of the compression function that it is a pseudorandom function and not that collisions are hard to find. No attack on HMAC-SHA-512 with the full hash function that costs less than the generic ones is known here. The checks of @sec:an-8-3 cover SHA-512 and HMAC-SHA-512 for branches and memory addresses that depend on a secret, and not for power or electromagnetic measurements.

**Taken together, in formats 1.3.0 and 1.4.0.** The cheapest published attack on HMAC-SHA-512 that reaches the content of a file is the key search: $2^{512}$ guesses, or $2^{256}$ Grover iterations. **Everything below it needs tagged messages of about $2^{256}$ SHA-512 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The format gives one tag per MAC key, on a message that nobody can choose.**

## The single ChaCha20 layer and the tweak {#sec:an-7}


### What a file shows of ChaCha20 {#sec:an-7-1}

Known plaintext gives, for every block, the first 32 bytes of one keystream block:

$$z_i = m_i\oplus c_i = \mathrm{G}(T_i,\; i \bmod 2^{32},\; \nu),$$

for a key $T_i$ that the attacker does not know, at a nonce and a counter that he knows. That is all. In the terms of [RFC 8439](#ref-rfc-8439), section 2.3, the state of 16 words holds four constants, the eight words of the key, the counter and the three words of the nonce; the block function runs 20 rounds on it and adds the input state to the result. The 32 bytes are the words 0 to 7 of that sum: the first four words of the state after the rounds with the public constants added, and the next four with the first half of $T_i$ added. The words 8 to 15 are never used and are wiped (`src/groovychacha_cipher.cpp`); @sec:an-10-5 has the state word by word. The consequences, each with its three costs:

- **One instance, one input, half a block.** Every $T_i$ is the key of one block function call, so an attacker has at most 256 bits of keystream of an instance, at one input. He has no second input under the same key, in this file or in any other, because the salt enters the tweak key, and in format 1.2.0 the message of every tweak as well. The published attacks on reduced-round ChaCha compare whole keystream blocks under one key at pairs of inputs (@sec:an-7-2).
- **The key of a block can be searched, and the search opens nothing.** A guess of $T_i$ is tested by one block function against the known $z_i$. **Work**: $2^{256}$ block functions; $2^{128}$ Grover iterations. **Data**: the plaintext of the block. **Memory**: negligible. With the whole plaintext of the block known, the search finds $T_i$ and, since 256 bits of keystream stand against 256 bits of key, about one further key that fits. $T_i$ is the key of no other block, and as an output of a PRF it says nothing about another tweak. With $b$ bits of the block known, about $2^{256-b}$ keys fit, and they narrow the rest of the block only as far as a random function from 256 bits to 256 bits fails to reach every value: such a function takes a fraction $1 - 1/e$ of the values, so the search excludes about a fraction $1/e$ of the candidates for the unknown part.
- **Many blocks do not make that search much cheaper.** A block function call tests one guess against the blocks that have its nonce and its counter. Within a file the counter is the block number, so that is one block, or $\lceil n/2^{32}\rceil$ blocks in a file of more than $2^{32}$ blocks, 128 GiB; across files the nonces differ, unless two files draw one, with probability $1/(2^{96}-1)$ for a pair. Up to about $2^{44}$ files a call meets about one block, and for $2^{64}$ files the most files with one nonce are about 2 (the factor $\delta$ of @sec:an-3-3, 2.17). With one input for all $N$ blocks, one call would test a guess against all of them, and the key of some block would be found after about $2^{256}/N$ calls: the search for many keys at once of @sec:an-4.
- **The tweak key of a file can be searched with a known block.** A guess of $K_{tw}$ gives $T_0$ in 4 SHA-256 compressions, in both formats, and is tested by one block function against a known $z_0$. **Work**: $2^{256}$ guesses; $2^{128}$ Grover iterations. **Data**: one known block. **Memory**: negligible. It gives the tweaks of that one file. This is the search for a 256-bit key again, the level of the search for $K$, which opens every file.
- **The tweaks stay hidden.** To learn $T_i$ without a search the attacker would have to compute the key of ChaCha20 from half a keystream block, which under the standard assumption on ChaCha20 costs no less than the search (@sec:an-10-4). So no output of HMAC-SHA-256 under $K$ or under the tweak key reaches him: he sees only what ChaCha20 makes of them. Compare the simplest construction, HMAC output XORed onto the data, which gives a byte of HMAC output for every known byte of plaintext. Under the PRF assumption this adds nothing; it matters only if HMAC-SHA-256 has a property that needs known outputs to be used, and none is known (@sec:an-6).

### Why one key for every block leaves the published attacks without data {#sec:an-7-2}

Every published attack on ChaCha with fewer rounds is differential-linear (@sec:an-10-2). It compares keystream blocks under the **same** key at two inputs that differ by a difference in the counter and nonce words that the attacker chose, and it counts a bias over many such pairs; a key recovery also computes rounds backwards from each whole keystream block under a guess of part of the key ([Xu et al.](#ref-xu-2024), section 2.4). The format gives none of these things:

| What the attacks use | What the format gives |
|---|---|
| Two keystream blocks of one key | one: $T_i$ is the key of one block function call, in this file and in every other, because the salt enters the tweak key, and in format 1.2.0 the message of every tweak as well |
| A chosen difference between two inputs | no choice: the counter is the block number, and the nonce is drawn inside `seal` |
| Many such pairs, $2^{27}$ to $2^{128}$ blocks of one key for a key recovery | none |
| Whole keystream blocks, to compute backwards from | the words 0 to 7 of the 16; the words 8 to 15 never leave the program (@sec:an-10-5) |
| For an attack with related keys, keys in a relation that the attacker knows | keys that are independent outputs of a PRF |

There is no pair to analyse, in this file or in any other. The same holds in Q2: a superposition query to the encryption draws a fresh salt and nonce, so it reaches keys that are never used again (@sec:an-7-6). A search for many keys at once finds little to share either, because the test of every key of the format has an input of its own, apart from files that draw one nonce ([@sec:an-3-3; @sec:an-4]).

This depends on the salt and the nonce being fresh for every encryption, which `src/container.cpp` enforces: both are drawn inside `seal`, and no interface accepts them from a caller (@sec:an-1). Behind a salt used twice two blocks of one key exist, at two nonces whose difference nobody chose (@sec:an-7-4).

| Attack on ChaCha20 through the format | Work | Data | Memory |
|---|---|---|---|
| Differential-linear key recovery or distinguisher, 7 to 7.5 of the 20 rounds | — | pairs of whole keystream blocks of one key at a chosen input difference; the format gives half a block per key, at one input | — |
| Search for one of $N$ keys at once | — | $N$ keys used at one input; the test of every key of the format has an input of its own, up to $2^{32}$ blocks of a file and about $2^{44}$ files in all ([@sec:an-3-3; @sec:an-4; @sec:an-7-5]) | — |
| Key search on one block (@sec:an-7-1) | $2^{256}$ block functions; $2^{128}$ Grover iterations | the plaintext of that block | negligible |

### The cipher layer {#sec:an-7-3}

**No diffusion and no chain.** A stream cipher XORs: bit $q$ of $c_i$ depends on bit $q$ of $m_i$ and on the keystream, and on nothing else of the message. Someone who changes a bit of the ciphertext changes the same bit of the plaintext, and someone who knows a plaintext block can turn it into any block of his choice, $c_i' = c_i\oplus m_i\oplus m_i'$, without a key. **The tag is the only guard against that**: it covers the header and every block and is checked before anything is decrypted (@sec:an-8), so a changed file is error 13 and nothing of it is decrypted. Making a changed file pass is the tag forgery of @sec:an-6: one success in $2^{256}$ tries, or about $2^{128}$ tags under one MAC key.

**Without the tweak, ChaCha20 remains.** Should the rule of one instance per block ever fail, the blocks concerned fall back to ChaCha20 as it is normally used:

| | What protects the blocks | Work | Data |
|---|---|---|---|
| A salt used twice, with two nonces (@sec:an-7-4) | ChaCha20 under one key at two nonces: key search | $2^{256}$; $2^{128}$ Grover iterations | a known block of one of the two files |
| A salt and a nonce used twice (@sec:an-7-4) | a key and a nonce used twice, which no use of ChaCha20 withstands: the same keystream on two texts | one XOR | the two files |

The format therefore does not allow the tweak or the randomisation to be switched off, and the tests check that two encryptions share neither salt, nonce nor first block **(tested)**.

### A salt used twice {#sec:an-7-4}

A tweak is used twice only when two files have the same tweak key, which needs two files made with one key file and the same random salt of 128 bits. Among $N$ files of one key file that happens with probability about $N^2/2^{129}$: about $2^{-65}$ for $2^{32}$ files, and an even chance near $2^{64}$ files. In phrase mode the salt enters Argon2 as well, and two files share a $K$ only with the same phrase and the same salt.

If it happened, the two files would share every key and every tweak, and their nonces would differ. That holds in both formats: one salt gives one tweak key, and in format 1.2.0 the same messages as well, so the tweaks are equal. Blocks at equal positions would then be encrypted under one ChaCha20 key and one counter with two nonces:

$$c_i = m_i\oplus \mathrm{G}(T_i, i, \nu),\qquad c_i' = m_i'\oplus \mathrm{G}(T_i, i, \nu').$$

- **What protects them.** ChaCha20 with one key and distinct nonces, which is its standard use: the two keystreams are unrelated as long as ChaCha20 under a uniform key is a PRF of nonce and counter. That assumption replaces the generator of @sec:an-3 for those blocks.
- **What an attacker has.** Two half keystream blocks of every key $T_i$, at two nonces whose difference nobody chose. The attacks of @sec:an-10-2 reach 7.5 of the 20 rounds with at least $2^{27}$ whole blocks of one key at chosen differences.
- **Key search.** A known block of one file now gives the key of the block at the same position of the other: $2^{256}$ block functions, **$2^{128}$ Grover iterations**, for every block apart, with the two files as data and negligible memory. The search for the tweak key (@sec:an-7-1) opens both files at the same level.
- **The tag.** The two files share the MAC key, so two tags under one key exist.

**The same nonce as well.** Two files of one key file share the salt and the nonce with probability $2^{-224}$ per pair: about $N^2/2^{225}$ among $N$ files, $2^{-161}$ for $2^{32}$ files. Their keystreams would be equal, block for block, and $c_i\oplus c_i' = m_i\oplus m_i'$ would show the XOR of the two plaintexts without any work. This is a key and a nonce used twice, which no use of ChaCha20 withstands, and the 96 random bits of the nonce are what stand before it once a salt is shared.

### Equal tweaks and equal inputs within one file {#sec:an-7-5}

Within one file the tweaks are independent 256-bit values. Two blocks have the same tweak, $T_i = T_j$, at the rate of random 256-bit values: **an even chance needs about $2^{128}$ blocks, $2^{133}$ bytes, in one file**, and a file is read into RAM as a whole. Even then the two keystreams differ, because the counters differ, unless $i\equiv j \pmod{2^{32}}$.

The counter is the block number modulo $2^{32}$, so in a file of more than $2^{32}$ blocks, 128 GiB, the blocks $i$ and $i + 2^{32}$ run ChaCha20 at the same nonce and counter. Their keys differ, so no keystream repeats; the cipher is checked against known answers on six blocks from block $2^{32}-3$ on **(tested)**. What the wrap changes is the count of @sec:an-7-1: one block function call can then test a guess against $\lceil n/2^{32}\rceil$ blocks.

Equal ciphertext blocks say nothing: $c_i = c_j$ means $m_i\oplus m_j = z_i\oplus z_j$, with a right-hand side made under two unknown keys, and happens by chance with probability $2^{-256}$ per pair.

### Period finding and superposition queries {#sec:an-7-6}

The quantum attacks that find a hidden period ([Simon](#ref-simon-1997); [Kaplan, Leurent, Leverrier and Naya-Plasencia](#ref-kaplan-2016-period), CRYPTO 2016, on CBC-MAC, GCM and other modes; known here from the abstract) work on a keyed function of an input that the attacker chooses, in which a secret value is XORed onto that input, as a tweak or a whitening key around a block cipher is. **This format has no such function.** The tweak is the key of ChaCha20, the message never enters the cipher, and the only inputs of the cipher are the key, the block number and the nonce, none of which a caller sets. The attacks of this kind have nothing to work on.

A superposition query to the encryption (Q2) would meet a keystream that is computed without the message: the query draws a fresh salt and nonce, the program computes classical keystream under fresh keys, and the message is XORed with it. [Anand, Targhi, Tabia and Unruh](#ref-anand-2016) show for the counter mode of a block cipher, which has this shape, that it stays secure under superposition queries if the cipher is a PRF against classical queries (known here from the abstract). That is a statement about that mode and not a proof for this scheme. HMAC under superposition queries is in @sec:an-6. The sensible assumption is that no such oracle exists: files are made by the key holder's machine only.

### Format 1.3.0: three streams on a block of 64 bytes {#sec:an-7-7}

[@Sec:an-7-1; to @sec:an-7-6] are for the formats of 256 bits. In format 1.3.0 known plaintext gives, for every block, the XOR of three whole keystream blocks (@sec:an-3-4):

$$z_i = m_i\oplus c_i = \mathrm{C}\big(T_i^A,\; i \bmod 2^{32},\; \nu_A\big)\oplus\mathrm{C}\big(T_i^B,\; i \bmod 2^{32},\; \nu_B\big)\oplus\mathrm{C}\big(T_i^C,\; i \bmod 2^{32},\; \nu_C\big),$$

for three keys that the attacker does not know, at three nonces and a counter that are public. Every key is the key of one block function call, at one input, and its keystream block is never shown alone. The published attacks on reduced-round ChaCha compare whole keystream blocks under one key at pairs of inputs (@sec:an-7-2); here every key has one block at one input, and that block is hidden under two others. The consequences:

- **The keys of a block are not determined.** The three keys have 768 bits and the block 512. Taken as independent random functions of their keys, the three streams give every value of a block about $2^{256}$ triples of keys, with a standard deviation of about $2^{128}$, so a known block leaves about $2^{256}$ triples that fit it, the true one among them. A triple that fits is found with a meet-in-the-middle: for a guess of key C, the blocks of all keys A in a table, and for every key B a look-up of $z_i$ XORed with the blocks of B and C, which finds about one pair. **Work**: about $2^{257}$ block functions for the first triple; about $2^{256}$ Grover iterations. **Data**: the plaintext of the block. **Memory**: $2^{256}$ keystream blocks. The triple found is that of the block with probability about $2^{-256}$, and no test tells them apart: the keys of a block are used for nothing else, and as outputs of a PRF they say nothing about another key. What the search gives is a triple of keys that decrypts that one block to the plaintext that was already known.
- **Why three streams.** With two streams of 256-bit keys on a block of 512 bits, about one other pair of keys fits a known block beside the true one, and a fraction $1/e$ of the values of a block has no pair at all: a known block then fixes its two keys up to about two candidates, and the meet-in-the-middle above finds them with $2^{257}$ block functions and $2^{256}$ blocks of memory. With one stream a guess of the key is tested by one call. Three streams put 768 bits of key on 512 bits of block.
- **What a block shows of its keys, statistically.** Over uniform keys, the value of a block is not exactly uniform: the number of triples that give a value varies by about $2^{128}$ around $2^{256}$, and the value of a block under uniform keys lies at a statistical distance of about $\sqrt{2/\pi}/2\cdot 2^{-128} = 2^{-129.3}$ from a uniform value. That is the most that any test of one block can tell. With a work $t$, a search for the triples that fit a block tests about $t^2$ of them for $t$ up to $2^{256}$, which tells the block from uniform by about $t^2/2^{768}$; beyond that, with the blocks of all keys of one stream in a table, by about $2^{-256}\sqrt{t/2^{256}}/2.5$, which reaches the $2^{-129.3}$ at $t = 2^{512}$. For the $2^{44.1}$ blocks of a year of one core (@sec:an-2-1) that is at most $2^{-85.3}$ in all. These are heuristic counts, with the streams taken for random functions of their keys.
- **ChaCha20 is not a group.** No key makes, as one block, the XOR of three blocks under three keys. Were it so, a block would take at most $2^{256}$ values, and a search over $2^{256}$ keys would tell it from a uniform value. That the three streams act as independent random functions of their keys is what the counts above take, and nothing published says otherwise.
- **The tweak key of a file can be searched with a known block.** A guess of $K_{tw}$ gives the three keys of block 0 in 6 compressions of SHA-512 and is tested by three block functions against a known $z_0$. **Work**: $2^{512}$ guesses; $2^{256}$ Grover iterations. **Data**: one known block. **Memory**: negligible. It gives the keys of that one file, at the level of the search for $K$, which opens every file.
- **Many blocks do not make a search cheaper.** A call of the block function tests a guess of the key of one stream against the streams that have its nonce and its counter, about one up to $2^{44}$ files (the factor $\delta_3$ of @sec:an-3-4), and a key of one stream decides no block.

**The nonces.** The three nonces of a file differ from each other and from zero, or `seal` stops with error 14, so the three streams of a block run at three inputs. They enter the tweak key as well as the inputs of ChaCha20. Equal ciphertext blocks say nothing, as in @sec:an-7-5: $c_i = c_j$ happens by chance with probability $2^{-512}$ per pair.

**A salt used twice.** Two files of one key file share the salt with probability $2^{-256}$ per pair: about $N^2/2^{257}$ among $N$ files, $2^{-193}$ for $2^{32}$ files, and an even chance near $2^{128.2}$ files. In phrase mode the salt enters Argon2 as well. Two such files share the MAC key and the mask, so two tags under one MAC key exist, and nothing else: the tweak key takes the three nonces, so the two files have tweak keys of their own and keys of their own in every block, as files of two key files do.

**A salt and three nonces used twice.** Two files of one key file share the salt and the three nonces with probability $1/\big((2^{256}-1)N_3\big)$ per pair, about $2^{-544}$, with $N_3$ the number of triples of nonces (@sec:an-3-4): an even chance near $2^{272.2}$ files. Their keystreams would be equal block for block, and $c_i\oplus c_i' = m_i\oplus m_i'$ would show the XOR of the two plaintexts without any work, as a key and a nonce used twice do in any use of ChaCha20. The 288 random bits of the nonces stand before it once a salt is shared.

**Equal keys and equal inputs within one file.** Within one file the keys of a stream are independent 256-bit values, and two blocks have one key in a stream at the rate of random values: an even chance needs about $2^{128}$ blocks. The counter is the block number modulo $2^{32}$, so in a file of more than $2^{32}$ blocks, 256 GiB, blocks $i$ and $i+2^{32}$ run each stream at the same nonce and counter, with keys of their own: no keystream repeats, and a call of the block function can test a guess against $\lceil n/2^{32}\rceil$ streams. The cipher is checked against known answers on six blocks from block $2^{32}-3$ on **(tested)**.

**Superposition queries** meet the same shape as in @sec:an-7-6: the keystream is computed without the message, under keys made from a fresh salt and fresh nonces.

`tools/toy_format.py` checks the counts of the keys that fit a block with keys of 6 bits on blocks of 12, the ratio of 256 to 512, and random functions in the place of the three streams. With one stream the keys reach at most 0.0156 of the values, $2^{-6}$, so a known block decides its key. With two streams no pair fits 0.3644 of the values, where $1/e$ is 0.3679, and a meet-in-the-middle on a known block finds 1.98 pairs on average, the true one among them. With three streams every value has triples, $2^6$ on average with a variance of 0.981 times the mean, and the count over all of them tells a block from uniform by 0.0493, where $\sqrt{2/\pi}/2\cdot 2^{-3}$ is 0.0499.

### Format 1.4.0: three streams on a segment {#sec:an-7-8}

At $n = 0$ a file of format 1.4.0 shows what a file of format 1.3.0 shows, and @sec:an-7-7 holds for it as it stands; with the $2^{44.4}$ blocks of a year at `max` (@sec:an-2-1), the count of @sec:an-7-7 tells them from uniform by at most about $2^{-84.9}$ in all. From $n = 1$ on, known plaintext gives for every block $j$ of a segment $s$

$$z_j = \mathrm{C}\big(T_s^A,\; j \bmod 2^{32},\; \nu_A\big)\oplus\mathrm{C}\big(T_s^B,\; j \bmod 2^{32},\; \nu_B\big)\oplus\mathrm{C}\big(T_s^C,\; j \bmod 2^{32},\; \nu_C\big),$$

for three keys that serve the $2^n$ blocks of the segment, at its $2^n$ counters and the three nonces of the file. The consequences:

- **Two blocks of a segment fix its keys.** The three keys have 768 bits and two blocks 1024. Taken as independent random functions of their keys, the three streams give about $2^{256}$ triples that fit one block, as in @sec:an-7-7, and a second block of the segment leaves of them the true triple and, with probability about $2^{-256}$, one more. A meet-in-the-middle finds the triple: the blocks of all keys A at the counter of the first block in a table, and for every pair of keys B and C a look-up of $z_j$ XORed with their blocks, about $2^{256}$ hits in all, each tested on the second block. **Work**: about $2^{512}$ look-ups, with $3\cdot 2^{256}$ block functions for the table and the blocks of B and C at the first block, and as many at the second for the hits. **Data**: the plaintext of two blocks of the segment. **Memory**: $2^{256}$ keystream blocks; with a table of $2^{256-r}$ keys A the search runs $2^r$ times. With a quantum computer, a search over the pairs of keys B and C with the table in a memory that it addresses with a quantum state takes about $2^{256}$ iterations, the level of Grover's search for $K$, and @sec:an-2-1 says what is known of such a memory; Grover's search over the three keys takes about $2^{384}$ iterations without it. The triple opens the $2^n$ blocks of its segment, 2 KiB at `high` and 16 KiB at `medium`, in that one file: the keys of a segment are used for nothing else, and as outputs of a PRF they say nothing about another key.
- **What two blocks show of their keys, statistically.** Two blocks of a segment take at most $2^{768}$ of the $2^{1024}$ values, so a test over the triples tells them from uniform. With a work $t$ up to $2^{256}$ it tests about $t^2$ triples and tells them by about $t^2/2^{768}$, as in @sec:an-7-7; with a table of the blocks of all keys of one stream, by about $t/2^{512}$, which reaches 1 at $t = 2^{512}$, the work at which a search for $K$ tells a file from uniform as well. These are heuristic counts, with the streams taken for random functions of their keys. No generic method for three lists with one solution that is known here does better than such a meet-in-the-middle by more than a small factor (@sec:an-14-3).
- **What a key gives to the published attacks.** A key makes $2^n$ whole keystream blocks at one nonce and counters that follow each other: 32 at `high`, 256 at `medium`, and up to 65536 in a file that is read. The published attacks on 7 to 7.5 of the 20 rounds use $2^{27}$ to $2^{128}$ keystream blocks of one key at pairs of inputs with a difference that the attacker chooses (@sec:an-10-2). A key of format 1.4.0 makes $2^{19}$ times fewer than the fewest of them at `medium`, $2^{22}$ times fewer at `high` and $2^{11}$ times fewer at $n = 16$. The counters of a segment differ in the low bits of the counter word, which nobody chooses: for every bit $b < n$ a segment has $2^{n-1}$ pairs of counters that differ in bit $b$ alone, 128 at `medium`. A file never shows a block of one key alone: every block is the XOR of the blocks of three keys at one counter.
- **The tweak key of a file can be searched with a known block,** as in @sec:an-7-7: a guess gives the keys of segment 0 in 6 compressions of SHA-512 and is tested by three block functions. **Work**: $2^{512}$ guesses; $2^{256}$ Grover iterations. **Data**: one known block. **Memory**: negligible. It opens that one file.
- **Many segments do not make a search cheaper.** The table of the meet-in-the-middle holds the blocks of one stream at one counter and one nonce. The segments of a file have counters of their own and the files nonces of their own, so up to about $2^{44}$ files a table serves one segment (the factor $\delta_3$ of @sec:an-3-4).
- **Equal keys and equal inputs within one file.** Two segments of one file have one key in a stream with probability $2^{-256}$ per pair. $2^n$ divides $2^{32}$, so the counter wraps at the end of a segment, after $2^{32}$ blocks, 256 GiB: blocks $j$ and $j+2^{32}$ run each stream at one input under the keys of two segments, and no key meets one input twice. The cipher is checked against known answers on six blocks from block $2^{32}-3$ on, and against the keys of their segments on both sides of segment boundaries, for every $n$ from 0 to 16 **(tested)**.
- **Salts, nonces and levels.** A salt used twice, or a salt and three nonces, give what @sec:an-7-7 says, with the same probabilities. The tweak key takes $n$ as well, so two files of one key file with one salt and one triple of nonces at two levels have keys of their own.
- **Superposition queries** meet the same shape as in @sec:an-7-6.

`tools/toy_format.py` runs the meet-in-the-middle with keys of 6 bits on blocks of 12 and random functions in the place of the three streams at two counters. In 64 trials, 4096 look-ups each, it finds the triple of the segment every time, among 1.03 triples that fit both blocks on average; for 4096 pairs of uniform blocks it finds 0.0156 on average, where $2^{-6}$ is 0.0156.
