# Mathematical analysis of GroovyChaCha 1.2.1

GroovyChaCha writes and reads two file formats, GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, and writes format 1.2.0 when nothing asks. Both are one ChaCha20 layer on a 256-bit block, with a secret 256-bit tweak for every block that is the ChaCha20 key of that block, a random salt and nonce for every file, and keys, tweaks and tag from HMAC-SHA-256 under a 256-bit key $K$; a phrase gives $K$ through Argon2. They differ in the name in their labels, in their magic and in the message of a tweak, which in format 1.2.0 also holds the salt of the file (section 1). This document is the analysis of both: where it says "the format", what it says holds for both, and where they differ it names each. It says what the format gives an attacker, what each attack on it costs, why the hash function of the format is SHA-256 (section 5), and what is known about ChaCha20 and what the format needs from it (section 10). Everything refers to the code in [src/](src/): the cipher is [src/groovychacha_cipher.cpp](src/groovychacha_cipher.cpp), ChaCha20 [src/chacha20.cpp](src/chacha20.cpp), the derivation of the keys [src/keys.cpp](src/keys.cpp), the container [src/container.cpp](src/container.cpp) and SHA-256 with HMAC [src/sha256.cpp](src/sha256.cpp). Items marked **(tested)** are checked by a test of the suite (section 13). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of section 2. **An attack is costed in three things, work, data and memory, and only the first of them is a number of operations** (section 2.1). The document works out no cryptanalysis of its own: what it says of ChaCha20, of HMAC-SHA-256 and of Argon2 is what is published, with the source named, and the rest is counting from the sizes of the format. Section 3.1 reduces the confidentiality and the integrity of a file to two assumptions, one on HMAC-SHA-256 and one on ChaCha20, and section 3.2 gives a bound for each format without a factor of the number of keys, with the permutation of ChaCha20 taken as a random permutation; with the salt in the message of every tweak, the bound of format 1.2.0 is the closer of the two to the count of a key search. Section 3.3 takes HMAC-SHA-256 as a keyed random function as well and bounds the files of format 1.2.0 of any number of key files: about $2^{256}$ evaluations of the primitives up to $2^{44}$ files in all, and $2^{254.9}$ for $2^{64}$. Claims about the cost of an attack are heuristic arguments about a construction that nobody else has reviewed.

## Contents

1. [The scheme](#1-the-scheme)
2. [Attacker models](#2-attacker-models)
    - [2.1 What an attack costs: work, data and memory](#21-what-an-attack-costs-work-data-and-memory)
3. [The security argument: the tweak as the ChaCha20 key of a block](#3-the-security-argument-the-tweak-as-the-chacha20-key-of-a-block)
    - [3.1 The reduction](#31-the-reduction)
    - [3.2 All keys at once](#32-all-keys-at-once)
    - [3.3 More than one key file](#33-more-than-one-key-file)
4. [Key search](#4-key-search)
5. [The choice of x: why HMAC-SHA-256](#5-the-choice-of-x-why-hmac-sha-256)
    - [5.1 Requirement 1: a key as long as the ChaCha20 key](#51-requirement-1-a-key-as-long-as-the-chacha20-key)
    - [5.2 Requirement 2: the quantum level of a 256-bit key](#52-requirement-2-the-quantum-level-of-a-256-bit-key)
    - [5.3 Requirement 3: a key as long as the output of HMAC](#53-requirement-3-a-key-as-long-as-the-output-of-hmac)
    - [5.4 Requirement 4: the tag](#54-requirement-4-the-tag)
    - [5.5 Requirement 5: one output, one use](#55-requirement-5-one-output-one-use)
    - [5.6 Conclusion: x = 256](#56-conclusion-x--256)
6. [Attacks on HMAC-SHA-256](#6-attacks-on-hmac-sha-256)
7. [The single ChaCha20 layer and the tweak](#7-the-single-chacha20-layer-and-the-tweak)
    - [7.1 What a file shows of ChaCha20](#71-what-a-file-shows-of-chacha20)
    - [7.2 Why one key for every block leaves the published attacks without data](#72-why-one-key-for-every-block-leaves-the-published-attacks-without-data)
    - [7.3 The cipher layer](#73-the-cipher-layer)
    - [7.4 A salt used twice](#74-a-salt-used-twice)
    - [7.5 Equal tweaks and equal inputs within one file](#75-equal-tweaks-and-equal-inputs-within-one-file)
    - [7.6 Period finding and superposition queries](#76-period-finding-and-superposition-queries)
8. [Mode properties, key derivation and side channels](#8-mode-properties-key-derivation-and-side-channels)
    - [8.1 The salt and the keys of a file](#81-the-salt-and-the-keys-of-a-file)
    - [8.2 The per-block tweak](#82-the-per-block-tweak)
    - [8.3 Side channels: constant-time verification](#83-side-channels-constant-time-verification)
9. [The phrase: Argon2i and Argon2id with 2 GiB](#9-the-phrase-argon2i-and-argon2id-with-2-gib)
10. [ChaCha20](#10-chacha20)
    - [10.1 The cipher and this implementation](#101-the-cipher-and-this-implementation)
    - [10.2 What is known about ChaCha20](#102-what-is-known-about-chacha20)
    - [10.3 How each property meets this scheme](#103-how-each-property-meets-this-scheme)
    - [10.4 What the scheme needs from ChaCha20](#104-what-the-scheme-needs-from-chacha20)
    - [10.5 The state and the final addition](#105-the-state-and-the-final-addition)
11. [Summary of the attacks: work, data and memory](#11-summary-of-the-attacks-work-data-and-memory)
12. [What is not covered](#12-what-is-not-covered)
13. [Where the figures come from](#13-where-the-figures-come-from)
14. [References](#14-references)
    - [14.1 Papers and books](#141-papers-and-books)
    - [14.2 Standards and specifications](#142-standards-and-specifications)
    - [14.3 Statements without a named source](#143-statements-without-a-named-source)

## 1. The scheme

$K$ is 256 bits: the four keys of 16 hexadecimal digits of a key file, or 32 bytes of the output of Argon2 for a phrase (section 9). With $\mathrm{H}_X$ for HMAC-SHA-256 ([RFC 2104](#ref-rfc-2104), [FIPS 180-4](#ref-fips-180-4)) under the key $X$, the 16-byte salt from the header of the file, and N for the name of the format, `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`, the keys of a file are

$$K_{tw} = \mathrm{H}_K\big(\text{"N tweak"}\,\|\,\text{salt}\big),\qquad
K_{mac} = \mathrm{H}_K\big(\text{"N mac"}\,\|\,\text{salt}\big),$$

$$\lambda = \mathrm{H}_K\big(\text{"N pad"}\,\|\,\text{salt}\big)_{0}:$$

the tweak key $K_{tw}$ and the MAC key $K_{mac}$ are 32 bytes each, a whole output, and the mask $\lambda$ of the length byte of the padding is the first byte of its output. The tweak of block $i$ is one whole output under the tweak key:

$$T_i = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.2.0 block"}\,\|\,\text{salt}\,\|\,i\big)\quad\text{(format 1.2.0)},\qquad
T_i = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.0.0 block"}\,\|\,i\big)\quad\text{(format 1.0.0)},$$

with $i$ as 8 bytes, most significant first, and the first block as number 0. The message of a tweak is 48 bytes in format 1.2.0 and 32 bytes in format 1.0.0. Let $\mathrm{C}(k, j, \nu)$ be the 64 bytes that the block function of ChaCha20 ([RFC 8439](#ref-rfc-8439), section 2.3) gives for the 256-bit key $k$, the 32-bit block counter $j$ and the 96-bit nonce $\nu$, and $\mathrm{G}$ its first 32 bytes. For the padded plaintext blocks $m_0,\dots,m_{n-1}$ of 32 bytes and the nonce $\nu$ of the header:

$$z_i = \mathrm{G}(T_i,\; i \bmod 2^{32},\; \nu),\qquad c_i = m_i\oplus z_i .$$

Decryption is the same operation, $m_i = c_i\oplus z_i$. Block $i$ is the ChaCha20 encryption of RFC 8439, section 2.4, of the 32-byte message $m_i$ under the key $T_i$ with the nonce $\nu$ and the initial counter $i \bmod 2^{32}$. There is no cipher key of the file and no chaining: the tweak is the key, and every block is encrypted by a ChaCha20 instance of its own.

A file is `magic | log2 m, t, p, v | salt | nonce | c_0 ... c_(n-1) | tag`: the header of 36 bytes (the magic `47 43 01 20`, that is `G`, `C`, 1, 0x20, for format 1.2.0, and `47 43 01 00` for format 1.0.0; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant, 0 Argon2id and 1 Argon2i; a salt of 16 bytes; a nonce of 12 bytes), the $n\ge 1$ blocks, and

$$\text{tag} = \mathrm{H}_{K_{mac}}(\text{header}\,\|\,c_0\,\|\cdots\|\,c_{n-1}),$$

32 bytes. Salt and nonce are drawn from the system random generator inside the sealing routine (`seal`) on every encryption. No interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero salt or nonce. The padding adds 1 to 32 bytes (section 8), so a message of $b$ bytes gives a file of $36 + 32(\lfloor b/32\rfloor + 1) + 32$ bytes, and the smallest file has 100.

Key material by mode:

| | Key file | Phrase |
|---|---|---|
| $K$ | the 32 bytes of the four keys | 32 bytes of the output of Argon2 over the phrase and the salt |
| $K_{tw}$, $K_{mac}$, $\lambda$ | HMAC-SHA-256 under $K$, as above | the same |
| Salt | input to every key under $K$ | input to Argon2 and to every key under $K$ |
| Varies per file | the salt, hence every key of the file and every tweak, and the nonce | the salt, hence $K$ and everything derived from it, and the nonce |

The labels of a format share the prefix of its name and differ in the word after it (`tweak`, `mac`, `pad` under $K$; `block` under $K_{tw}$), so every key and every tweak is a domain-separated output of a PRF. $K$ keys HMAC and nothing else: ChaCha20 gets an output of HMAC under the tweak key, never bytes of $K$.

The two formats side by side; everything not in the table is the same in both:

| | Format 1.2.0 | Format 1.0.0 |
|---|---|---|
| Name in the labels and the e-mail tag lines | `GroovyChaCha 1.2.0` | `GroovyChaCha 1.0.0` |
| Magic | `47 43 01 20` | `47 43 01 00` |
| Message of the tweak $T_i$ | `"GroovyChaCha 1.2.0 block"` ‖ salt ‖ $i$, 48 bytes | `"GroovyChaCha 1.0.0 block"` ‖ $i$, 32 bytes |

Either message fits in one block of SHA-256 with its padding, so a tweak is two compressions in both formats.

```mermaid
flowchart LR
    S["salt (format 1.2.0)"] -.-> H
    I["block number i"] --> H["HMAC-SHA-256 under K_tw"]
    H --> T["T_i (32 B)"]
    T -- "key" --> L["ChaCha20 block function"]
    N["nonce, counter i mod 2^32"] --> L
    L -- "first 32 B" --> X(("XOR"))
    m["m_i (32 B)"] --> X
    X --> CI["c_i"]
```

## 2. Attacker models

Three settings are used throughout:

- **Classical.** The attacker has classical computation and, at most, classical access to an encryption oracle.
- **Q1.** The attacker has a quantum computer but only classical access to the encryption. This fits stored files: the data must be collected classically and cannot be amplified afterwards; only the attacker's own computation gets a quantum speed-up.
- **Q2.** The attacker can query the encryption in superposition. This is not realistic for file encryption, but it is the model in which the exponential quantum speed-ups ([Simon's algorithm](#ref-simon-1997)) are known, so it is included to show which structures would be exposed if such an oracle existed (section 7.6).

[Shor's algorithm](#ref-shor-1997) does not apply: the scheme is purely symmetric, and how keys are exchanged is outside this analysis. [Grover's algorithm](#ref-grover-1996) finds a $k$-bit key in about $2^{k/2}$ iterations, each running the whole test in superposition; it parallelises poorly, $S$ machines giving only a factor $\sqrt S$. Two further terms are used: an **instance** is ChaCha20 under the key $T_i$ of one block; the **deployed scheme** is the file format, with the tweak and a fresh salt and nonce for every encryption.

### 2.1 What an attack costs: work, data and memory

**An attack has three costs, and more machines buy only two of them.** A level such as $2^{256}$ is a figure of work. Whether an attack can be mounted at all is decided as often by the other two, and this document gives all three for every attack (the table of section 11 has them side by side).

| Cost | What it is | Who supplies it | What more machines give |
|---|---|---|---|
| **Work** | evaluations of the ChaCha20 block function or of SHA-256 that the attacker makes himself | the attacker | more work: it is spread over as many machines and as much time as he has |
| **Data** | texts encrypted under the key that is attacked; for the attacks on ChaCha20, keystream of one instance. Chosen texts are texts that the key holder encrypts at the attacker's choice | the key holder's machine, text by text, at its own speed | **nothing**: no machine of the attacker makes one text |
| **Memory** | what has to be kept while the attack runs: the texts of a count, a table | the attacker | more memory, but all of it has to exist at one time and stay within reach of the computation |

**Key search costs work and nothing else.** A guess of $K$ is tested on the tag of one file: 9 compressions of SHA-256 for the smallest file (section 5.6) and a few hundred bytes of memory. For a cipher without a shortcut it is the cheapest attack, which is why the level of a cipher is given as a number of operations. For this scheme it is $2^{256}$ guesses, or $2^{128}$ Grover iterations (section 4).

**Every other attack in this document is limited by data.** The differential-linear attacks on reduced-round ChaCha and the collision attacks on HMAC compare many texts of one instance or of one MAC key. The format gives an instance half a keystream block and a MAC key one tag (sections 3, 6 and 7). In the deployed scheme the data of these attacks is not costly. **It does not exist, and no amount of work makes it.**

**Data comes at the speed of the key holder's machine.** A year has $2^{24.9}$ seconds. The program encrypts 41 MB/s on one core (section 13), which is about $1.3$ million blocks of 32 bytes a second, or about $2^{45.2}$ blocks in a year:

| What is made | Rate | Whose machine |
|---|---|---|
| guesses of $K$ | 9 SHA-256 compressions each | the attacker's, and he may have any number of them |
| blocks of a file | about $2^{45.2}$ a year on one core | the key holder's, and it is the only one |
| $2^{128}$ blocks of one file, $2^{133}$ bytes, the birthday bound of the 256-bit tweaks (section 7.5) | about $2^{82.8}$ years of one core | the key holder's |

The attacker multiplies the first row by the machines he has, and nobody multiplies the others. A file is read into memory as a whole (section 8), so a file of one key holder holds what that machine's RAM holds.

**Memory is the data, kept.** A count over pairs of texts finds its pairs by sorting the texts on what must be equal. Every text is held until the count is done, so the memory of such an attack is its data. A collision search among $2^{128}$ tags of 32 bytes holds $2^{133}$ bytes.

**Where data has decided.**

- *A keystream used twice.* Two texts XORed with the same keystream show the XOR of the two texts, whatever the length of the key: the work is one XOR, and the data, two texts under one key and one input, is everything. In this format that data needs two files of one key file with the same salt and the same nonce (section 7.4).
- *Reduced-round ChaCha.* The published key recoveries on 7 of the 20 rounds of ChaCha take between $2^{248}$ and $2^{142}$ computations, and between $2^{27}$ and $2^{128}$ keystream blocks under one key, at inputs that the attacker chooses in pairs with a fixed difference (section 10.2). There the data is what decides: in this format a ChaCha20 key makes the first half of one keystream block, at one input that nobody chooses (sections 7.1 and 7.2).

**A quantum computer lowers the work and not the data.**

- *Work.* Grover's algorithm takes the square root of a search, with the iterations one after another.
- *Data.* The texts are classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. An attack that tests $2^g$ guesses against $D$ texts takes about $2^{g/2}$ Grover iterations, and $D$ stays $D$. The square root is taken of the guessing and not of the data ([Kaplan et al.](#ref-kaplan-2016-linear): with classical data only the guessing of the key gains). This is the model Q1.
- *Superposition queries.* In the model Q2 the number of queries does fall: to about its square root for differential and linear distinguishers ([Kaplan et al.](#ref-kaplan-2016-linear)). A query of this kind needs the key holder's machine to encrypt a superposition, and a stored file is not such a machine.
- *Memory.* To search stored texts or a table in superposition, a quantum computer needs a memory that it addresses with a quantum state (QRAM). [Jaques and Rattew](#ref-jaques-rattew-2025) survey the proposals and conclude that cheap QRAM that scales is unlikely with the proposals that exist, though not proven impossible; [Jaques and Schanck](#ref-jaques-schanck-2019) give cost models that count the memory of a quantum computation. Both are known here from their abstracts.
- *In this document.* No level that is stated for the scheme depends on whether such a memory can be built: Grover on $K$ needs one file and no memory to speak of.

**How this document counts.** Every attack is listed with its work, its data and its memory. The level of the scheme is the cheapest attack of all, which is the key search, and a data figure does not raise it. A data figure says which attacks the format excludes, and what would be left to an attacker if a salt were ever used twice (section 7.4). The data figures are those of the cheapest attacks known here. They are not lower bounds.

## 3. The security argument: the tweak as the ChaCha20 key of a block

A tweak that is XORed onto the data before and after a stream cipher cancels: $(m\oplus T)\oplus z\oplus T = m\oplus z$. A tweak of a stream cipher therefore has to enter the state of the cipher. The state of ChaCha20 holds a 256-bit key, a 96-bit nonce and a 32-bit counter ([RFC 8439](#ref-rfc-8439)), and the format puts the tweak where the key is: the tweak of a block is the ChaCha20 key of that block, and the block is 256 bits, as long as its key.

Assume that HMAC-SHA-256 under a 32-byte key is a pseudorandom function (PRF). To an attacker without $K$, the tweak key, the MAC key and the mask of a file are then independent and uniform, new for every salt; and every tweak $T_i$ is an independent uniform string of 256 bits. Three things follow, and together they are the security argument of the scheme.

**1. What an attacker sees.** The ciphertext block is

$$c_i = m_i\oplus \mathrm{G}(T_i,\; i \bmod 2^{32},\; \nu),$$

a one-time pad on $m_i$ whose pad is the first half of one ChaCha20 keystream block under a uniform key that is used for this block and never again. The nonce and the counter are public. All that a file gives an attacker with known plaintext is the list $\mathrm{G}(T_0, 0, \nu), \mathrm{G}(T_1, 1, \nu), \dots$ for independent uniform keys $T_i$ that he does not see. Choosing the plaintext changes nothing: the keystream does not depend on the plaintext, and every encryption draws a fresh salt and nonce. There is no decryption oracle, since the tag is checked first.

**2. What that asks of ChaCha20.** Confidentiality holds as long as $\mathrm{G}(T, j, \nu)$ for a uniform secret $T$ and known $j$ and $\nu$ cannot be told from a uniform string of 256 bits: ChaCha20 as a generator of 256 bits from a uniform 256-bit seed, used once for every seed. For a file of $n$ blocks, an attacker's advantage is at most that against HMAC-SHA-256 under $K$ with three queries, plus that against HMAC-SHA-256 under the tweak key with $n$ queries and under the MAC key with one, plus $n$ times that against the generator; section 3.1 has the bound for any number of files, with its derivation, and section 3.2 a bound in which no factor of the number of keys appears, with the permutation of ChaCha20 taken as a random permutation, and section 3.3 one for the files of format 1.2.0 of many key files, with HMAC-SHA-256 taken as a keyed random function as well. This is less than the standard use of ChaCha20 asks of it, where one key makes any number of whole keystream blocks at inputs that follow each other, and where the analysis assumes that ChaCha20 under one key is a PRF of nonce and counter ([Procter](#ref-procter-2014)): the generator is that PRF asked once, with half of its answer left out. Leaving out outputs cannot help an attacker: what he computes from half a block at one input he can compute from many whole blocks (section 10.4). Two extreme cases show the range:

- With a $\mathrm{G}$ that does not depend on its key, the pad is public and the scheme outputs $m_i$ in clear. The cipher is necessary.
- With $\mathrm{G}(T, j, \nu) = T$, the scheme is $c_i = m_i\oplus T_i$, a one-time pad whose pad is an output of the PRF, although such a map is no cipher at all. A known plaintext block then shows $T_i$, an output of HMAC-SHA-256.

Under the PRF assumption ChaCha20 is therefore not the first thing an attacker has to break: it has to turn a uniform key into 256 bits that look uniform, and it keeps the tweaks out of sight (section 7.1). These are two requirements, and the second case shows that the first does not include the second (section 10.4). The confidentiality of the deployed scheme is carried by the tweak, that is by HMAC-SHA-256, as long as the generator holds.

**3. Key search.** The only secret behind $K_{tw}$, $K_{mac}$, $\lambda$ and every $T_i$ is $K$, and under the PRF assumption no output helps to find another output or a part of $K$. So **there is no partial-key test**: no guess of fewer than 256 bits can be confirmed or refuted, which leaves brute force over $K$ at about $2^{256}$, or Grover over $K$ for a quantum attacker (section 4). The cheapest test of a guess does not run the cipher at all: derive the MAC key and check the tag. The keys below $K$ have 256 bits as well, and a search for one of them costs the same $2^{256}$ and gives less: the tweak key opens one file, and the key of one block opens nothing that the search did not start from (sections 4 and 7.1).

**What the argument rests on.**

- **The PRF assumption.** The generic attacks on HMAC-SHA-256 are a search over its 256-bit key and collisions in its 256-bit chaining state, which need about $2^{128}$ queries under one key. A file of $n$ blocks makes three queries under $K$, $n$ under its tweak key and one under its MAC key. Section 6 lists the published attacks on HMAC-SHA-256 and what each of them needs.
- **The generator.** That 20 rounds of ChaCha give 256 bits that cannot be told from uniform, for a uniform key and one known input. Section 10 says what is published about ChaCha20: the attacks reach 7.5 of its 20 rounds, and each of them compares keystream blocks of one key at inputs that differ by a chosen difference (section 7.2).
- **One use per tweak.** The tweak depends on the salt and on the block index: the salt is in its key in both formats, and in format 1.2.0 in its message as well. The salt has 128 bits, so two files made with one key file share a salt with probability $2^{-128}$ per pair, and about $2^{64}$ files are needed before one such pair is expected. What a shared salt gives is in section 7.4. Within one file two blocks have the same tweak with probability $2^{-256}$ per pair (section 7.5).
- **ChaCha20 behind the tweak.** If a salt were ever used twice, the blocks concerned would still be protected by ChaCha20 under one key and two nonces, its standard use (section 7.4).

### 3.1 The reduction

This section states the argument of section 3 as a bound on the advantage of an attacker and derives it. It is for a key file: $K$ is 256 uniform bits, and the salt, the nonce and the padding of every file come from a generator whose output is uniform. The bound and its derivation hold for both formats, each with its own labels.

**The two assumptions as advantages.**

- *HMAC-SHA-256 as a PRF.* A distinguisher puts up to $Q$ messages to a function and answers 0 or 1. $\mathrm{Adv}^{\mathrm{H}}(Q, t)$ is the largest difference, over the distinguishers that run in time $t$, between the probability of the answer 1 when the function is HMAC-SHA-256 under a uniform key of 256 bits and that probability when it is a random function from messages to 256 bits.
- *ChaCha20 as a generator used once.* A distinguisher names one counter $j$ and one nonce $\nu$, gets 256 bits and answers 0 or 1. $\mathrm{Adv}^{\mathrm{G}}(t)$ is the largest difference, over the distinguishers that run in time $t$, between the probability of the answer 1 when the bits are $\mathrm{G}(T, j, \nu)$ for a uniform key $T$ and that probability when they are uniform. Such a distinguisher puts one query to ChaCha20 as a PRF of counter and nonce and drops half of the answer, so $\mathrm{Adv}^{\mathrm{G}}(t)$ is at most the advantage against that PRF with one query (section 10.4).

**The attacker.** $A$ runs in time $t$ and has two kinds of queries. It chooses each of them after the answers to those before it, and at the end it answers 0 or 1.

| Query | $A$ gives | $A$ gets | Number |
|---|---|---|---|
| Encryption | a message | a file | $q$ files, with $\sigma$ blocks in all and at most $n$ blocks in one file |
| Decryption | a file that no encryption query returned | the message, or the error | $q_d$ files |

**The two worlds.** In the real world `seal` and `unseal` answer under $K$. In the ideal world an encryption query for a message of $b$ bytes gets a header as `seal` writes it, with a fresh salt and nonce, and after it $32(\lfloor b/32\rfloor + 2)$ uniform bytes in the place of the blocks and the tag; every decryption query gets the error. $\mathrm{Adv}(A)$ is the probability that $A$ answers 1 in the real world minus that probability in the ideal world.

A small $\mathrm{Adv}(A)$ is two properties at once:

- **Confidentiality.** The files show the number of blocks of a message and nothing else of it, to an attacker who chooses messages and submits files.
- **Integrity.** No file that `seal` did not make is accepted.

The two properties, and the order of this format, encryption and then a MAC over the ciphertext, are the subject of [Bellare and Namprempre](#ref-bellare-namprempre-2000), known here by its bibliographic record. The derivation below uses no result of that paper.

**The bound.** With $t'$ for $t$ and the time to answer the queries of $A$, that is to encrypt the $\sigma$ blocks and to compute the tags of the files submitted:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(3(q+q_d),\,t'\big) + (q+q_d)\,\mathrm{Adv}^{\mathrm{H}}\big(1+q_d,\,t'\big) + \frac{q_d}{2^{256}} + q\,\mathrm{Adv}^{\mathrm{H}}(n,\,t') + \sigma\,\mathrm{Adv}^{\mathrm{G}}(t') + \frac{q(q-1)}{2\,(2^{128}-1)} .$$

**The derivation.** Six worlds lead from the real one, world 0, to the ideal one, world 5. Each step replaces one thing, and its cost is one term of the bound:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 | HMAC-SHA-256 under $K$ | a random function $\rho$ | $\mathrm{Adv}^{\mathrm{H}}(3(q+q_d), t')$ |
| 2 | HMAC-SHA-256 under the MAC key of every salt | a random function $\mu_s$ for every salt $s$ | $(q+q_d)\,\mathrm{Adv}^{\mathrm{H}}(1+q_d, t')$ |
| 3 | the answer to every decryption query | the error | $q_d/2^{256}$ |
| 4 | HMAC-SHA-256 under the tweak key of every file | a random function for every file | $q\,\mathrm{Adv}^{\mathrm{H}}(n, t')$ |
| 5 | the keystream $\mathrm{G}(T_i, i \bmod 2^{32}, \nu)$ of every block | 256 uniform bits | $\sigma\,\mathrm{Adv}^{\mathrm{G}}(t')$ |
| all | the runs in which two files draw one salt | left out | $q(q-1)/(2\,(2^{128}-1))$ |

- **A salt drawn twice.** Let $S$ be the event that two of the $q$ encryption queries draw the same salt. `seal` draws a salt from the generator, among the $2^{128}-1$ values that are not all zero, and the salt depends on nothing else. So in every world $S$ has the same probability, at most $q(q-1)/2$ pairs times $1/(2^{128}-1)$. Let $P_i$ be the probability that in world $i$ the attacker answers 1 and $S$ does not happen. The probability of the answer 1 is at most $P_0 + \Pr[S]$ in world 0 and at least $P_5$ in world 5, so $\mathrm{Adv}(A)\le (P_0 - P_5) + \Pr[S]$, and step $i$ bounds $P_{i-1} - P_i$. Every distinguisher below runs $A$ once, answers its queries, and answers 1 when $A$ does and $S$ has not happened.
- **Step 1: the keys of a file.** The distinguisher answers the queries by the code of `seal` and `unseal`, with the function it is given in the place of HMAC-SHA-256 under $K$. A file takes three messages, the labels `tweak`, `mac` and `pad`, each with the salt of the file: at most $3(q+q_d)$ in all. With HMAC-SHA-256 under $K$ this is world 0 and with a random function world 1, so $P_0 - P_1\le \mathrm{Adv}^{\mathrm{H}}(3(q+q_d), t')$. The three messages of a salt differ from each other and from those of every other salt. In world 1 the tweak key, the MAC key and the mask of a salt are therefore uniform, and independent of each other and of those of every other salt.
- **Step 2: the MAC keys.** At most $q+q_d$ salts occur, in the files made and in the files submitted. Without $S$ the MAC key of a salt makes one tag, and it checks at most $q_d$ submitted files: at most $1+q_d$ messages. The functions are replaced one salt at a time, in the order in which the salts occur. The distinguisher for a salt uses random functions for the salts before it, the function it is given for this salt, and HMAC-SHA-256 under keys that it draws for the salts after it. Each of the at most $q+q_d$ replacements costs at most $\mathrm{Adv}^{\mathrm{H}}(1+q_d, t')$.
- **Step 3: no submitted file is accepted.** The body of a file is the file without its tag: the header, which holds the salt $s$, and the blocks. In world 2 the tag of a body $x$ is $\mu_s(x)$. Take a submitted file with the body $x$ and the tag $\tau$. If an encryption query has returned the body $x$, it returned it with the tag $\mu_s(x)$, and $\tau$ is another value, since the file is none that was returned: the answer is the error. If not, nothing that $A$ has seen in world 3 before this query depends on $\mu_s(x)$, so $\tau$ is that value with probability $2^{-256}$. Worlds 2 and 3 run alike until a submitted file carries the tag of its body, which in world 3 happens to one of the $q_d$ files with probability at most $q_d/2^{256}$.
- **Step 4: the tweak keys.** From world 3 on, a submitted file meets no key. The tweak keys that are used are those of the $q$ files made, whose salts differ without $S$. A file puts the numbers of its blocks to HMAC-SHA-256 under its tweak key, with the label `block`, and in format 1.2.0 with its salt: at most $n$ messages, which differ as the numbers do. The functions are replaced one file at a time, as in step 2, each at a cost of at most $\mathrm{Adv}^{\mathrm{H}}(n, t')$. In world 4 the tweak of every block of every file is uniform and independent of every other, and it is the key of one call of the block function.
- **Step 5: the blocks.** The keystreams are replaced one block at a time, in the order in which the blocks are made, at most $\sigma$ of them. The distinguisher for a block takes uniform bits as the keystream of the blocks before it. For this block it names the counter and the nonce and takes the 256 bits it is given. For each block after it, it draws a key and computes $\mathrm{G}$. Each replacement costs at most $\mathrm{Adv}^{\mathrm{G}}(t')$.
- **World 5 is the ideal world.** A block is $c_i = m_i\oplus u_i$ with 256 uniform bits $u_i$ that are used for nothing else, so it is uniform whatever the message, the padding and the mask are. The tag of a file is the value of $\mu_s$ at one message, for a salt that no other file has, so it is uniform and independent of everything else. Every decryption query gets the error.

**What the bound says.**

- **An attacker on the format is an attacker on one of the two primitives.** Four of the six terms are advantages against HMAC-SHA-256 as a PRF and against the generator. The reduction does not say how large they are: that is the subject of sections 6 and 10.
- **Two terms are numbers.** A guessed tag, $q_d/2^{256}$, and a salt drawn twice, about $q^2/2^{129}$: $2^{-65}$ for $2^{32}$ files (section 7.4).
- **Integrity does not rest on ChaCha20.** Steps 1 to 3 are the integrity of a file, and the generator is not in them. A salt drawn twice leaves them as they are, with two tags under one MAC key.
- **Hiding the key is not asked of ChaCha20.** The bound asks of $\mathrm{G}$ that its output looks uniform. That it does not give its key away, the second requirement of section 10.4, is not in the bound: under the PRF assumption a tweak that became known would show nothing of another tweak or of a key (section 7.1).
- **The counter.** Step 5 needs every key to be used at one input. It does not need two blocks to have different inputs, so a file of more than $2^{32}$ blocks is within the bound (section 7.5).
- **The factors $\sigma$, $q$ and $q+q_d$.** A replacement of one key at a time costs the advantage against one key, times the number of keys. If the search for a key is the best attack on each key, with an advantage of about $t/2^{256}$ for the work $t$, the four terms come to about $(\sigma + 2q + q_d)\,t/2^{256}$. For $2^{45.2}$ blocks, a year of one core (section 2.1), that reaches 1 at a work of about $2^{211}$, where the count of section 4 has $2^{256}$. The difference is the search for one of many keys at once. Section 4 counts that the keys of the format, each tested at an input of its own apart from the blocks of files that draw one nonce, are not searched together; that count is not part of this bound. Section 3.2 replaces all keys of one kind at once and makes it part of a bound, which reaches 1 at a work of about $2^{250}$ for format 1.0.0 and about $2^{254}$ for format 1.2.0; section 3.3 makes it part of a bound for format 1.2.0 in a model that takes HMAC-SHA-256 for a keyed random function as well, at about $2^{256}$ evaluations up to $2^{44}$ files.
- **A quantum computer with classical queries (Q1).** Every distinguisher runs $A$ once, from start to end, and answers classical queries. The bound therefore holds for an attacker with a quantum computer, with $\mathrm{Adv}^{\mathrm{H}}$ and $\mathrm{Adv}^{\mathrm{G}}$ taken over distinguishers with a quantum computer and classical queries. In format 1.2.0 step 4 can also replace all tweak keys at once, for $\mathrm{Adv}^{\mathrm{H}}_q(\sigma, t')$ of section 3.2 in the place of $q\,\mathrm{Adv}^{\mathrm{H}}(n, t')$, and that step holds in Q1 as well; the term $\sigma\,\mathrm{Adv}^{\mathrm{G}}(t')$ remains.

**What the bound does not cover.**

- **A phrase.** There $K$ is an output of Argon2 over the phrase and the salt, and it is unknown as far as the phrase is. A bound for that mode needs a model of Argon2 and a count of the guesses of the phrase (section 9).
- **More than one key file.** The bound is for one $K$; section 3.3 bounds the files of format 1.2.0 of many key files.
- **Superposition queries (Q2)** (section 7.6).
- **What is outside the two worlds.** A generator whose output is not uniform, side channels (section 8.3), and an implementation that does not compute what section 1 says.
- **Review.** Nobody else has checked the derivation.

### 3.2 All keys at once

The bound of section 3.1 replaces the keys of one kind one at a time, and each replacement costs the advantage against one key: $\sigma$ times for the keys of the blocks, $q$ times for the tweak keys and $q+q_d$ times for the MAC keys. This section replaces all keys of one kind at once, as the analysis of ChaCha20-Poly1305 for many users by [Degabriele, Govinden, Günther and Paterson](#ref-degabriele-2021) does, and gives a bound without those factors. Like that analysis, it takes the permutation of ChaCha20 as a random permutation. It is for a key file, with the attacker, the two worlds and the event $S$ of section 3.1, and it gives one bound for each format: the formats differ here, because in format 1.2.0 the salt is in the message of every tweak.

**The model.** The 20 rounds of ChaCha20 are a permutation $\pi$ of 512 bits, and the block function is $\mathrm{C}(k, j, \nu) = \pi(x)\boxplus x$: $x$ is the state of section 10.5 for the key $k$, the counter $j$ and the nonce $\nu$, and $\boxplus$ adds the 16 words modulo $2^{32}$. The model takes $\pi$ as a permutation drawn uniformly at random. In both worlds $A$ may call $\pi$ and $\pi^{-1}$, $p$ times in all; the real world makes the files with the same $\pi$, and the ideal world does not use it. A call takes time, so $p\le t$.

**What it asks of HMAC-SHA-256.**

- *A PRF for many keys at once.* $\mathrm{Adv}^{\mathrm{H}}_u(Q, t)$ is $\mathrm{Adv}^{\mathrm{H}}(Q, t)$ of section 3.1 with $u$ functions in the place of one. The distinguisher puts up to $Q$ messages in all, each to a function of its choice and no message to two of them, and the functions are HMAC-SHA-256 under $u$ independent uniform keys of 256 bits, or $u$ independent random functions. For $u = 1$ it is $\mathrm{Adv}^{\mathrm{H}}(Q, t)$. Replacing the functions one at a time bounds it by $u$ times the advantage for one; how far below that it lies is a property of HMAC-SHA-256 and not of the reduction.
- *Tweaks that are hard to guess (format 1.0.0).* $M$ is the largest number of the $2^{256}$ keys under which HMAC-SHA-256 gives one value at the message of a block, the label `block` with a block number, or equal values at the messages of two blocks. Under a uniform key a tweak is a given value, and two tweaks are equal, with probability at most $M/2^{256}$. $M$ is no further assumption: a distinguisher that puts one or two of these messages and compares the answers with a value, or with each other, has the advantage $(N-1)/2^{256}$ when $N$ keys give that value or that equality, so $M\le 1 + 2^{256}\,\mathrm{Adv}^{\mathrm{H}}(2, t_0)$ for the time $t_0$ of two messages and a comparison. If HMAC-SHA-256 behaves here as a random function of the key, $M$ is about 68, the largest of $2^{64}\cdot 2^{256}$ counts of keys, one for every block number and value, each close to a Poisson count of mean 1.

**The inputs of the block function.** The input of block $i$ is its counter $i \bmod 2^{32}$ and the nonce of its file. Two blocks of one file share an input only when their numbers differ by a multiple of $2^{32}$, so a file has at most $\lceil n/2^{32}\rceil$ blocks at one input, and two files share inputs only if they draw the same nonce, which a pair does with probability $1/(2^{96}-1)$. The most files with one nonce are at most one more than the pairs of files with one nonce. So the most blocks at one input, over all the files made, are on average at most

$$\bar d = \Big\lceil \frac{n}{2^{32}}\Big\rceil\Big(1 + \frac{q(q-1)}{2\,(2^{96}-1)}\Big),$$

which is about 1 for files of up to $2^{32}$ blocks, 128 GiB, and up to $2^{40}$ files.

**The bound of format 1.0.0.** With $t'$ for $t$ and the time to answer the queries and the calls of $A$:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(3(q+q_d),\,t'\big) + \mathrm{Adv}^{\mathrm{H}}_{q+q_d}\big(q+q_d,\,t'\big) + \frac{q_d}{2^{256}} + \frac{\bar d\,M\,p}{2^{256}} + \frac{(\bar d-1)\,M\,\sigma}{2^{257}} + \frac{M\,\sigma\,(p+\sigma)}{2^{383}} + \frac{q(q-1)}{2\,(2^{128}-1)} .$$

**Its derivation.** Five worlds lead from the real one, world 0, to the ideal one, world 4. As in section 3.1, $P_i$ is the probability that in world $i$ the attacker answers 1 and $S$ does not happen, $\mathrm{Adv}(A)\le (P_0 - P_4) + \Pr[S]$, and step $i$ bounds $P_{i-1} - P_i$:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 | HMAC-SHA-256 under $K$ | a random function $\rho$ | $\mathrm{Adv}^{\mathrm{H}}(3(q+q_d), t')$ |
| 2 | HMAC-SHA-256 under the MAC keys, all at once | a random function $\mu_s$ for every salt $s$ | $\mathrm{Adv}^{\mathrm{H}}_{q+q_d}(q+q_d, t')$ |
| 3 | the answer to every decryption query | the error | $q_d/2^{256}$ |
| 4 | the keystream of every block, with its tweak under the tweak key | 256 uniform bits | $\bar dMp/2^{256} + (\bar d-1)M\sigma/2^{257} + M\sigma(p+\sigma)/2^{383}$ |
| all | the runs in which two files draw one salt | left out | $q(q-1)/(2\,(2^{128}-1))$ |

- **Steps 1 and 3** are those of section 3.1. The distinguishers of steps 1 and 2 draw the permutation value by value, as the calls of $A$ and the blocks need it.
- **Step 2: the MAC keys at once.** The distinguisher is given $q+q_d$ functions and takes one for every salt, in the order in which the salts occur. To the function of a salt it puts the bodies of the files with that salt, for the tag of the file made and for the check of every file submitted: at most $q+q_d$ messages in all. A body holds its salt, so no message goes to two functions. With HMAC-SHA-256 under uniform keys this is world 1, and with random functions world 2.
- **Step 4: the blocks.** World 3 makes a block as $m\oplus z$, with $z$ the first 32 bytes of $y\boxplus x$, $y = \pi(x)$, and $x$ the state of the block: the constants, the tweak $T$ in the place of the key, the counter and the nonce. Were $y$ 512 bits drawn for this block alone, $z$ would be uniform, as in world 4, and world 3 differs from that only in the events below. In world 4 the calls of $A$ go to a permutation that the blocks do not use, and nothing that $A$ sees depends on the tweak keys or on the words of $y$ that $z$ leaves out, so the events are counted there:
    - *A call of $\pi$ at the state of a block*, before or after the block is made. A call names a counter and a nonce, and the $p$ calls meet on average at most $\bar d\,p$ blocks with theirs. The key of a call is the tweak of such a block with probability at most $M/2^{256}$, since the tweak key is uniform and unseen: $\bar d\,M\,p/2^{256}$ in all.
    - *Two blocks with one state.* On average at most $(\bar d-1)\,\sigma/2$ pairs of blocks share an input, and the tweaks of a pair are equal with probability at most $M/2^{256}$: $(\bar d-1)\,M\,\sigma/2^{257}$.
    - *A call of $\pi^{-1}$ at the $y$ of a block.* The words 8 to 15 of $y$ are 256 bits that nothing shows, and $z$ shows the words 4 to 7 of $y$ only with the first half of the tweak added. A call meets a block with probability at most $M/2^{384}$: $p\sigma M/2^{384}$ for all.
    - *Values that a permutation does not repeat.* An answer to a call that is the state or the $y$ of a block, and a $y$ that $\pi$ has given before: uniform values of 512 bits against at most $p+\sigma$ others, at most $5\sigma(p+\sigma)/2^{512}$. With the term before, at most $M\sigma(p+\sigma)/2^{383}$.
- **World 4 is the ideal world**, as world 5 is in section 3.1, with a permutation for the calls of $A$ that the files do not use.

**What the bound of format 1.0.0 says.**

- **No factor of the number of keys.** The terms that grow with the work of the attacker are the two advantages against HMAC-SHA-256 and $\bar d\,M\,p/2^{256}$, and none of them has the factor $\sigma$, $q$ or $q+q_d$. A call of the permutation tests a guess of a key against the blocks that share its input, about one: the count of sections 4 and 7.1, which in this model is part of the bound.
- **How large the bound is.** If the search for a key is the best attack on HMAC-SHA-256, each of its two advantages is about $t/2^{256}$: the MAC keys take messages of their own, so a guess is tested against one MAC key at a time, and the keys share only the two key pads of a guess (section 4). With $\bar d = 1$ and $M = 68$ the terms that grow with the work then come to about $70\,t/2^{256}$, which reaches 1 at a work of about $2^{250}$, where the bound of section 3.1 reaches 1 at about $2^{211}$ for $2^{45.2}$ blocks and the count of section 4 has $2^{256}$. The factor $M$ is the most keys that give one value, a multi-collision of HMAC-SHA-256 in its key.
- **Why the model.** Without it the tweaks have to be made uniform first, as step 4 of section 3.1 does. The files put the same messages to their tweak keys, the label `block` with the block number, and against HMAC-SHA-256 as a PRF for many keys at messages that they share, which shows its answers, the search for one of $q$ keys does gain the factor $q$ (section 4). The format never shows a tweak. In the model a tweak only has to be hard to guess, which $M$ says, and steps 4 and 5 of section 3.1 become one step.
- **ChaCha20-Poly1305.** [Degabriele et al.](#ref-degabriele-2021) bound ChaCha20-Poly1305 for many users in the same model and give an attack for every term of their bound. Their term for the search for a key grows as $p\cdot d/2^{256}$, with $d$ the largest number of users that encrypt under one nonce. The attacker chooses the nonces there, so $d$ can reach the number of encryptions, and a nonce masked with a random value of each key, as in TLS 1.3, keeps it small. In this format every block has a key of its own, no caller sets an input, and $\bar d$ is about 1. The paper is known here from its abstract and from the slides of the talk at CCS 2021, which give the model and the form of the bound.
- **The counter.** A file of more than $2^{32}$ blocks raises $\bar d$: one call then tests a guess against $\lceil n/2^{32}\rceil$ blocks of the file (section 7.5).

**The bound of format 1.2.0.** With the same $t'$:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(3(q+q_d),\,t'\big) + \mathrm{Adv}^{\mathrm{H}}_{q+q_d}\big(q+q_d,\,t'\big) + \frac{q_d}{2^{256}} + \mathrm{Adv}^{\mathrm{H}}_{q}\big(\sigma,\,t'\big) + \frac{\bar d\,p}{2^{256}} + \frac{(\bar d-1)\,\sigma}{2^{257}} + \frac{\sigma\,(p+\sigma)}{2^{383}} + \frac{q(q-1)}{2\,(2^{128}-1)} .$$

**Its derivation.** Worlds 0 to 3 and steps 1 to 3 are those of format 1.0.0. Step 4 is taken in two:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 4a | HMAC-SHA-256 under the tweak keys, all at once | a random function for every salt of a file made | $\mathrm{Adv}^{\mathrm{H}}_q(\sigma, t')$ |
| 4b | the keystream of every block, with its uniform tweak | 256 uniform bits | $\bar dp/2^{256} + (\bar d-1)\sigma/2^{257} + \sigma(p+\sigma)/2^{383}$ |

- **Step 4a: the tweak keys at once.** From world 3 on, a submitted file meets no key, and the tweak keys that are used are those of the $q$ files made, whose salts differ without $S$. The distinguisher is given $q$ functions and takes one for every such salt. To the function of a salt $s$ it puts the messages of the blocks of that file, `"GroovyChaCha 1.2.0 block"` ‖ $s$ ‖ $i$: $\sigma$ in all. Every message holds its salt, so no message goes to two functions, which is what $\mathrm{Adv}^{\mathrm{H}}_u$ allows. With HMAC-SHA-256 under uniform keys this is world 3, and with random functions world 4a, in which the tweak of every block of every file is uniform and independent of every other.
- **Step 4b: the blocks.** Step 4 of format 1.0.0, with tweaks that are uniform: a given value, or the tweak of another block, has the probability $2^{-256}$, so $M = 1$. A call of $\pi$ at the state of a block costs $\bar d\,p/2^{256}$, two blocks with one state $(\bar d-1)\,\sigma/2^{257}$, and a call of $\pi^{-1}$ at the $y$ of a block with the values that a permutation does not repeat $p\sigma/2^{384} + 5\sigma(p+\sigma)/2^{512}\le\sigma(p+\sigma)/2^{383}$. World 4b is the ideal world, as world 4 is for format 1.0.0.

**What the bound of format 1.2.0 says.**

- **Three advantages and one count.** If the search for a key is the best attack on HMAC-SHA-256, each of the three advantages against it is about $t/2^{256}$, and with $\bar d = 1$ the terms that grow with the work of the attacker come to about $4\,t/2^{256}$, which reaches 1 at a work of about $2^{254}$. For comparison: the bound of format 1.0.0 comes to about $70\,t/2^{256}$ and reaches 1 at about $2^{250}$, the bound of section 3.1 reaches 1 at about $2^{211}$ for $2^{45.2}$ blocks, and the count of section 4 has $2^{256}$.
- **Why the salt in the message.** In format 1.0.0 every file puts the same messages to its tweak key, so the tweak keys cannot be replaced all at once by a PRF for many keys, and the bound needs $M$. In format 1.2.0 the messages of two files differ in the salt, step 4a replaces all tweak keys at once, and the factor $M$ goes from the bound.
- **The model for the blocks alone.** "Why the model" holds for format 1.0.0. In format 1.2.0 the tweaks are uniform before the blocks are counted, and the model is needed for the blocks only; [Degabriele et al.](#ref-degabriele-2021) take ChaCha20-Poly1305 in the same model.
- **A ChaCha20 that gave its key away.** The bound does not ask that $\mathrm{G}$ hides its key (section 3.1). Were that to fail, every file of format 1.0.0 would show an output of HMAC-SHA-256 under its tweak key at the one message `block` ‖ 0, the same in every file, and a search for one of $q$ tweak keys would gain the factor $q$ (section 4). In format 1.2.0 that message holds the salt of the file, and a guess of a tweak key is tested against one file.
- **The counter**, as for format 1.0.0.

**What the bound does not cover.**

- **A permutation that is not random.** The permutation of ChaCha20 maps the state of 16 zero words to itself, and a state with its columns moved round to the result with its columns moved round (section 10.5). With the constants in words 0 to 3, no state of the cipher is the zero state, and no two states of the cipher are a shift or a rotation of each other (section 10.5). That $\pi$ has nothing else that an attack can use is what the model assumes.
- **A quantum computer (Q1).** The bounds count calls of $\pi$ one at a time. A quantum computer that computes the rounds calls $\pi$ in superposition, and Grover's algorithm finds the key of a block in about $2^{128}$ such calls (section 4). For Q1 the bound of section 3.1 holds, in both formats; for format 1.2.0 with step 4a in the place of its step 4 (section 3.1).
- **HMAC-SHA-256 for many keys at once.** No result known here bounds $\mathrm{Adv}^{\mathrm{H}}_u$. The estimates above rest on the count of section 4, which section 3.3 makes part of a bound for format 1.2.0, in a model that takes HMAC-SHA-256 for a keyed random function.
- **More than one key file.** The bounds of sections 3.1 and 3.2 are for one $K$. Replacing the key files one at a time gives $u$ key files at most $u$ times the bound for one, with the queries, the calls and the work of the whole run. A bound without that factor would take steps 1 and 2 for all key files at once, and these put one message to the keys of two key files when a file of one key file is submitted to another, which $\mathrm{Adv}^{\mathrm{H}}_u$ does not allow. In format 1.2.0 step 4a does go through for all key files at once: a submitted file never reaches a tweak, and the files of different key files have different salts without $S$. Steps 1 and 2 keep the limit; section 3.3 has none, in a model that takes HMAC-SHA-256 for a keyed random function, for the files of format 1.2.0.
- **A phrase, superposition queries (Q2), what is outside the two worlds, and review**, as in section 3.1.

### 3.3 More than one key file

Sections 3.1 and 3.2 are for one key file. This section bounds the files of many key files at once, in a model that takes HMAC-SHA-256 for a keyed random function and the permutation of ChaCha20 for a random permutation, and against an attacker without a quantum computer. The files made are of format 1.2.0, since the salt in the message of every tweak is what lets the tweak keys of all files be replaced at once (section 3.2); the files submitted may be of either format. The terms of the evaluations of the primitives reach 1 at about $2^{256}/\max\{\eta,\delta\}$ evaluations for any number of key files, where $\eta$ bounds the expected largest number of key files that make files with one salt and $\delta$ the expected largest number of blocks at one input of the block function: about $2^{256}$ up to $2^{44}$ files in all, $2^{254.9}$ for $2^{64}$ and $2^{251.2}$ for $2^{96}$. It is the setting of the bound for many users of ChaCha20-Poly1305 by [Degabriele et al.](#ref-degabriele-2021) (section 3.2), whose factor $d$, the users that encrypt under one nonce, $\delta$ counts for nonces that `seal` draws.

**The model.**

- *HMAC-SHA-256 as a keyed random function.* $R$ maps a key of 32 bytes and a message to 256 bits, every value uniform and independent of all the others (a keyed random oracle). The format takes $R(X,\cdot)$ wherever section 1 has $\mathrm{H}_X$, and the attacker can evaluate $R$ at any key and message, as it can compute HMAC-SHA-256. [Dodis, Ristenpart, Steinberger and Tessaro](#ref-dodis-2012) show that HMAC on a Merkle-Damgård hash function such as SHA-256, with keys of one fixed length at least two bits shorter than its block, is indifferentiable from such a function if its compression function is ideal, up to a term below $13c^2/2^{256}$ for $c$ evaluations of the compression function in all. By the composition theorem of indifferentiability ([Maurer, Renner and Holenstein](#ref-maurer-2004)), a bound proven with $R$ then holds for HMAC up to that term, in a game with one attacker in one stage, as this one is; [Ristenpart, Shacham and Shrimpton](#ref-ristenpart-2011) prove it with concrete terms for such games and show that it fails for games of more than one stage. Every key of this format has 32 bytes, against a block of 64. The term reaches 1 at about $2^{126}$ evaluations, so from an ideal compression function the bound of this section holds up to about $2^{126}$; its $2^{256}$ takes HMAC-SHA-256 itself as the random function. HMAC-SHA-256 is not one: the generic attacks of section 6 tell it from one with tagged messages of about $2^{128}$ blocks under one key and tags on messages that the attacker puts together, and this format shows no output of HMAC-SHA-256 but the tags of its files, on messages that nobody chooses.
- *The permutation of ChaCha20 as a random permutation* $\pi$, as in section 3.2. The attacker can call $\pi$ and $\pi^{-1}$; the real world makes the files with the same $\pi$, and the ideal world does not use it.

**The attacker.** There are $u$ key files, whose keys $K_1,\dots,K_u$ are 256 uniform bits each and independent of each other. $A$ has the queries of section 3.1, and each query names a key file: $q$ files made in all, of format 1.2.0, with $\sigma$ blocks in all and at most $n$ in one file, and $q_d$ files submitted, of either format, none of them to a key file that returned it. A file submitted to a key file is *foreign* if it is of format 1.0.0, or if that key file has made no file with its salt before; $q_f$ of the files submitted are foreign. $A$ makes $q_h$ evaluations of $R$, of which $q_K$ are at messages of 38 or 40 bytes, $q_{tw}$ at messages of 48 bytes and $q_{mac}$ at messages of 68 bytes or more, and $p$ calls of $\pi$ or $\pi^{-1}$. Its running time does not enter: the bound holds for every attacker with these numbers. In the real world `seal` and `unseal` answer under the key of the key file named. In the ideal world every file made is a header and uniform bytes, as in section 3.1, every file submitted gets the error, and the calls of $A$ go to a permutation that the files do not use.

The lengths of the messages tell the uses of HMAC-SHA-256 apart, in both formats: under $K$ a label and the salt, 38 bytes for `mac` and `pad` and 40 for `tweak` ([src/keys.cpp](src/keys.cpp)); under a tweak key the message of a block, 48 bytes in format 1.2.0 and 32 in format 1.0.0; and under a MAC key a body, the header and the blocks, of 68 bytes or more, since `unseal` refuses a file with less than one block before it computes the tag ([src/container.cpp](src/container.cpp)).

**The bound.**

$$\mathrm{Adv}(A)\;\le\;\frac{\eta\,q_h+q_d}{2^{256}} + \frac{q_f}{2^{242}} + \frac{1}{2^{268}} + \frac{u(u-1)}{2^{257}} + \frac{\delta\,p}{2^{256}} + \frac{(\delta-1)\,\sigma}{2^{257}} + \frac{\sigma\,(p+\sigma)}{2^{383}} + \frac{q(q-1)}{2\,(2^{128}-1)(2^{96}-1)} ,$$

with

$$\eta \;=\; \sum_{t=1}^{u}\min\Big\{1,\;\frac{q^{t}}{t!\,(2^{128}-1)^{t-1}}\Big\},\qquad
\delta \;=\; \Big\lceil \frac{n}{2^{32}}\Big\rceil\sum_{t=1}^{q}\min\Big\{1,\;\frac{q^{t}}{t!\,(2^{96}-1)^{t-1}}\Big\} .$$

The factor $\eta$ is at least the expected largest number of key files that make a file with one salt, and $\delta$ at least the expected largest number of blocks at one input, a counter and a nonce (the derivation below). $\eta$ is 1 for one key file and at most $u$, and below $2^{128}$ files it is at most 34.04, since $34!$ is below $2^{128}-1$ and $35!$ above it. $\delta$ counts the nonces of the files of all key files as $\eta$ counts the salts. It bounds what $\bar d$ of section 3.2 bounds, and is the smaller of the two from about $2^{49}$ files on: 2.17 for $2^{64}$ files, where $\bar d$ is about $2^{31}$. For files of up to $2^{32}$ blocks, 128 GiB, with rounded figures:

| Files in all | $2^{32}$ | $2^{44}$ | $2^{48}$ | $2^{64}$ | $2^{80}$ | $2^{96}$ |
|---|---|---|---|---|---|---|
| $\eta$ | $1+2^{-65}$ | $1+2^{-41}$ | $1+2^{-33}$ | 1.5 | 2.0 | 3.04 |
| $\delta$ | $1+2^{-33}$ | 1.002 | 1.5 | 2.17 | 5.0 | 27.3 |
| $2^{256}/\max\{\eta,\delta\}$ | $2^{256.0}$ | $2^{256.0}$ | $2^{255.4}$ | $2^{254.9}$ | $2^{253.7}$ | $2^{251.2}$ |

A file of more than $2^{32}$ blocks multiplies $\delta$ by $\lceil n/2^{32}\rceil$ (section 7.5). The last term of the bound, for two files of one key file with one salt and one nonce, is $2^{-161}$ for $2^{32}$ files and $2^{-97}$ for $2^{64}$, and it reaches 1 near $2^{112.5}$ files.

For one key file, steps 1 to 3 below can replace $R$ under $K$ at every message of 38 or 40 bytes, of both formats and every salt, and $R$ under each MAC key that this gives at the bodies of its format and salt, as section 3.1 replaces the keys of every salt. A file submitted then passes with probability $2^{-256}$ whatever its salt, $\eta$ is 1, and the terms $q_f/2^{242} + 2^{-268}$ and $u(u-1)/2^{257}$ go: the bound is $(q_h + q_d + \delta p)/2^{256}$ and its last three terms, about $2^{256}$ up to $2^{44}$ files, where section 3.2 has about $2^{254}$ if HMAC-SHA-256 under many keys at once gives no more than the key search. With many key files that replacement would make an evaluation of $R$ under a guess a test of every key file, since a file with any salt can be submitted to every one of them; this section replaces the keys of the salts that a key file makes and no others, and counts what a file submitted with another salt can do.

**The derivation.** Four worlds lead from the real one, world 0, to the ideal one, world 4. Steps 1 to 3 of section 3.2 become one step, from world 0 to a world 3 in which every file submitted gets the error, and steps 4a and 4b are those of format 1.2.0 in section 3.2, over the files of all key files. A key file $j$ and a salt $s$ with which it makes a file, at any point of the run, are an *instance* $(j,s)$; the files of an instance share their keys and their tweaks.

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 to 3 | $R$ under $K_j$ at the three messages of format 1.2.0 with the salt of every instance $(j,s)$; $R$ under the MAC key of every instance, at the bodies of format 1.2.0 that hold its salt; the answer to every file submitted | a random function $\rho_j$ for every key file and a random function $\mu_{j,s}$ for every instance, which only the format uses; the error, with a check of the file at the end of the run | $\big(\eta(q_K+q_{mac})+q_d\big)/2^{256} + q_f/2^{242} + 2^{-268} + u(u-1)/2^{257}$, and a share of $q(q-1)/\big(2\,(2^{128}-1)(2^{96}-1)\big)$ |
| 4a | $R$ under the tweak key of every instance, at the messages of its blocks | a random function $\theta_{j,s}$ for every instance, which only the format uses | $\eta\,q_{tw}/2^{256}$, and a share of the same term |
| 4b | the keystream of every block and the tag of every file | 256 uniform bits each | $\delta p/2^{256} + (\delta-1)\sigma/2^{257} + \sigma(p+\sigma)/2^{383}$, and the rest of that term |

- **Salts and nonces drawn twice.** The derivation leaves out no run, where sections 3.1 and 3.2 leave out the runs of $S$. Files of one key file with one salt share their keys and their tweaks; files of two key files with one salt have keys from two keys $K_j$. Let $J$ be the largest number of key files that make a file with one salt. $J\ge t$ needs $t$ files with one salt, and $t$ given files have one salt with probability $1/(2^{128}-1)^{t-1}$, since a salt is drawn among $2^{128}-1$ values, independent of everything before it. So $\Pr[J\ge t]\le\binom{q}{t}/(2^{128}-1)^{t-1}\le q^t/\big(t!\,(2^{128}-1)^{t-1}\big)$, and since $J\le u$, the expected value $\mathrm{E}[J] = \sum_{t\ge 1}\Pr[J\ge t]$ is at most $\eta$. In the same way the largest number $L$ of files with one nonce, at most $q$, has $\mathrm{E}[L]\le\delta/\lceil n/2^{32}\rceil$, since a nonce is drawn among $2^{96}-1$ values. A file has at most $\lceil n/2^{32}\rceil$ blocks at one input (section 3.2), so the largest number $D$ of blocks at one input is at most $\lceil n/2^{32}\rceil L$, and $\mathrm{E}[D]\le\delta$. With $P_i$ the probability that $A$ answers 1 in world $i$, $\mathrm{Adv}(A) = P_0 - P_4$.
- **Steps 1 to 3: the keys, the tags and the files submitted.** World 3 takes the values of $\rho_j$ in the place of those of $R$ under $K_j$ at the three messages of format 1.2.0 with the salt of every instance $(j,s)$, the labels `tweak`, `mac` and `pad` with $s$, and $\mu_{j,s}(x)$ in the place of $R$ under the MAC key of the instance at every body $x$ of format 1.2.0 that holds $s$. It answers every file submitted with the error, and checks the file at the end of the run, when it is known which salts each key file makes: a file of format 1.2.0 submitted to key file $j$ with a salt $s$ that $j$ makes, before or after, by $\mu_{j,s}$; any other as `unseal` checks it, by $R\big(R(K_j, \mathrm{mac}_s), x\big)$ with $\mathrm{mac}_s$ the message of `mac` of its format with $s$, where in format 1.2.0 a MAC key that is that of an instance with $s$ stands for its function $\mu$. The checks change nothing that $A$ sees. In world 3 nothing is decrypted, and nothing that $A$ sees depends on a key $K_j$, on the MAC key of an instance, or on a value of $\mu_{j,s}$ other than the tags of the files of the instance; a value of $R$ at a message of 38 or 40 bytes, or of 68 bytes or more, that $A$ has not evaluated is uniform, whatever $A$ has seen. Worlds 0 and 3 run alike, and the check of every file submitted decides in world 3 as `unseal` does in world 0, unless one of six events happens, each bounded in world 3:
    - *$A$ evaluates $R$ under $K_j$ at a message of format 1.2.0 of 38 or 40 bytes with a salt that key file $j$ makes,* before or after it makes it. The keys are uniform and independent of what $A$ sees, and at most $J$ key files make the salt of the message: at most $J/2^{256}$ for an evaluation, and with $\mathrm{E}[J]\le\eta$ at most $\eta q_K/2^{256}$ for all of them.
    - *$A$ evaluates $R$ under the MAC key of an instance, at a body of format 1.2.0 that holds its salt:* at most $J/2^{256}$ for an evaluation, in the same way, and $\eta q_{mac}/2^{256}$ for all of them. By the lengths of the messages, an evaluation counts in this event or in the one before, and not in both.
    - *Two key files have one key:* at most $u(u-1)/2^{257}$. World 3 would then take values of $R$ under that key from two functions, or from one function and from $R$; the count of the last event also takes the key of a key file independent of the others.
    - *Two key files that make one salt have one MAC key for it.* Their tags would then be values of one function, which world 3 takes from two. The two MAC keys are values of two functions $\rho_j$, equal with probability $2^{-256}$, and two files have one salt with probability $1/(2^{128}-1)$: at most $q(q-1)/\big(2^{257}(2^{128}-1)\big)$ over the pairs of files of two key files. With the like event of step 4a that is $2\cdot 2^{-256}/(2^{128}-1)$ for such a pair, less than its share $1/\big((2^{128}-1)(2^{96}-1)\big)$ of the last term of the bound, which step 4b needs for the pairs of files of one key file only.
    - *A file of format 1.2.0 submitted to a key file that makes its salt passes its check,* whether the key file makes the salt before or after: at most $q_d/2^{256}$, as in step 3 of section 3.1. A body that the instance has made before has another tag in the file, since the file is none that the key file returned, and any other value of $\mu_{j,s}$ is one that $A$ had not seen when it chose the tag.
    - *A file of format 1.0.0, or one submitted to a key file that never makes its salt, passes its check.* The file is foreign. Let it have the salt $s$, the body $x$ and the tag $\tau$, let it be submitted to key file $j$, and let $m'$ key files make $s$ if it is of format 1.2.0, and $m' = 0$ if it is of format 1.0.0. Let $w$ be the number of keys at which $A$ has evaluated $R$ at $x$ with the value $\tau$, and $c$ the number of keys at which $A$ has evaluated $R$ at $\mathrm{mac}_s$ with the value one of those $w$ keys. In world 3, $K_j$ and the MAC keys of the $m'$ instances with $s$ are uniform and independent of what $A$ has seen, and three cases make up the probability:
        - $K_j$ is one of the $c$ keys: $c/2^{256}$.
        - $K_j$ is another key at which $A$ has evaluated $R$ at $\mathrm{mac}_s$. The MAC key is then the value that $A$ got, and the file passes only if that value is the MAC key of one of the $m'$ instances, or if a value of $R$ at $x$ that $A$ has not evaluated is $\tau$: at most $(m'+1)/2^{256}$ over all such keys.
        - $K_j$ is a key at which $A$ has not evaluated $R$ at $\mathrm{mac}_s$. The MAC key is then uniform: one of the $w$ keys with probability $w/2^{256}$, the MAC key of one of the $m'$ instances with probability $m'/2^{256}$, and otherwise the tag is a value of $R$ that $A$ has not seen, $\tau$ with probability $2^{-256}$.

      Together, at most $(c+w+2+2m')/2^{256}$ for the file. Let $m$ be the largest number of evaluations of $A$ at one message of 38 bytes, or of 68 bytes or more, that give one value. Then $w\le m$ and $c\le m\,w\le m^2$. Every such evaluation gives a uniform value, so $t$ evaluations at one message give one value with probability at most $2^{-256(t-1)}$, and $m\ge 100$ has a probability of at most $\binom{q_h}{100}\,2^{-256\cdot 99}\le 2^{256}/100!$, which is below $2^{-268}$, for $q_h\le 2^{256}$; above that the first term of the bound exceeds 1. With $m\le 99$ and $m'\le J$, a foreign file passes with probability at most $(9902+2J)/2^{256}$, and the $q_f$ of them with at most $q_f(9902+2\eta)/2^{256}$, which is below $q_f/2^{242.7}$ since $\eta\le 34.04$ for fewer than $2^{128}$ files, and with more the last term of the bound exceeds 1: at most $q_f/2^{242} + 2^{-268}$ with the runs in which $m\ge 100$.
- **Step 4a: the tweak keys.** In world 3 the tweak key of an instance $(j,s)$ is the value of $\rho_j$ at the message of `tweak` with $s$, and it serves the blocks of the files of the instance and nothing else of the format: the format evaluates $R$ under it at the messages `"GroovyChaCha 1.2.0 block"` ‖ $s$ ‖ $i$ of these blocks, 48 bytes each. World 4a takes $\theta_{j,s}(i)$ for these values. The tweak keys of two instances with different salts put different messages to $R$, so they draw on different values of it even where the keys are equal; in format 1.0.0, whose files all put the same messages to their tweak keys, this step has no counterpart. Worlds 3 and 4a run alike unless one of two events happens, each bounded in world 4a, where nothing uses the tweak keys:
    - *$A$ evaluates $R$ under the tweak key of an instance, at the message of a block with its salt:* at most $J/2^{256}$ for an evaluation, as in steps 1 to 3, and $\eta q_{tw}/2^{256}$ for all of them.
    - *Two key files that make one salt have one tweak key for it.* Their blocks would then take their tweaks from one function, which world 4a takes from two. As for the MAC keys, at most $q(q-1)/\big(2^{257}(2^{128}-1)\big)$, within the share of the pairs of files of two key files in the last term of the bound.
- **Step 4b: the blocks and the tags.** World 4a makes a block as $m\oplus z$, with $z$ the first 32 bytes of $y\boxplus x$, $y = \pi(x)$, and $x$ the state of the block: the constants, the tweak $\theta_{j,s}(i)$ in the place of the key, the counter $i \bmod 2^{32}$ and the nonce of the file; and the tag of a file as the value of $\mu_{j,s}$ at its body. World 4 gives every block 256 uniform bits as $z$ and every file 256 uniform bits as its tag, and answers the calls of $A$ from a permutation that the files do not use. Were $y$ 512 bits drawn for this block alone, $z$ would be uniform, as in world 4, and the tags are values of $\mu_{j,s}$ at bodies that differ, unless two files of one instance have one nonce. World 4a differs from world 4 only in the events below, counted in world 4, where nothing that $A$ sees depends on the tweaks or on the words of $y$ that $z$ leaves out:
    - *A call of $\pi$ at the state of a block*, before or after the block is made. A call names a counter and a nonce, and at most $D$ blocks have them. The key of the call is the tweak of such a block with probability at most $2^{-256}$, since the tweaks are uniform and unseen: with $\mathrm{E}[D]\le\delta$, at most $\delta p/2^{256}$ in all.
    - *Two blocks with one state.* Two blocks at one number in two files of one instance with one nonce have one state, and two such files have one key file, one salt and one nonce: at most $q(q-1)/\big(2\,(2^{128}-1)(2^{96}-1)\big)$ over all pairs of files. A pair of files of two key files cannot be two such files, and its share pays for the events of steps 1 to 3 and 4a with one key for a salt. Two other blocks at one input have independent tweaks, equal with probability $2^{-256}$, and the blocks at one input, at most $D$ at each, make at most $\sigma(D-1)/2$ pairs in all: $(\delta-1)\sigma/2^{257}$. Two files of one instance with one body would have one tag in world 4a and two in world 4; they have one nonce, and their first blocks one state.
    - *A call of $\pi^{-1}$ at the $y$ of a block*, $p\sigma/2^{384}$, and *values that a permutation does not repeat*, $5\sigma(p+\sigma)/2^{512}$, as in section 3.2: at most $\sigma(p+\sigma)/2^{383}$ together.
- **World 4 is the ideal world,** as in section 3.2.

**A check at toy sizes.** [tools/toy_format.py](tools/toy_format.py) runs the format with keys and values of 8 bits, a state of 15 bits with a counter of one bit, three salts, three nonces and four key files, against an attacker that makes files with every key file; submits the files of one key file to another, altered files, files of both formats with any salt, and files built from the keys of a guess; evaluates $R$; and calls $\pi$ and $\pi^{-1}$ at the nonces of the files. In 1500 runs, almost all of them with files that share a salt within a key file and between key files, all of them with files that share a nonce, and most of them with a key file that makes the salt of a foreign file submitted to it before, worlds 0 and 3 run alike, checks included, in every run without one of the six events of steps 1 to 3, worlds 3 and 4a in every run without one of the two events of step 4a, and worlds 4a and 4 in every run without an event of step 4b. A world 3 with one function for every salt, a world 4a with one function for every file, a list of the events of steps 1 to 3 without the evaluations made before a key file makes the salt, and step 4b without the event of two blocks with one state fail that check. That shows the lists of events complete at those sizes; what the events cost is the count above.

**What the bound says.**

- **About $2^{256}/\max\{\eta,\delta\}$, for any number of key files.** The terms of the evaluations of $R$ and $\pi$ come to $(\eta q_h + \delta p)/2^{256}$, at most $\max\{\eta,\delta\}\,(q_h+p)/2^{256}$, and reach 1 at about $2^{256}/\max\{\eta,\delta\}$ evaluations: $2^{256}$ up to $2^{44}$ files in all, $2^{255.4}$ for $2^{48}$, $2^{254.9}$ for $2^{64}$ and $2^{251.2}$ for $2^{96}$, whatever the number of key files. Beyond $2^{44}$ files the nonces set the level: for $2^{64}$ files $\delta$ is 2.17, where $\eta$ is 1.5. Apart from the limit $u$ on $\eta$, the number of key files enters one term, $u(u-1)/2^{257}$, two key files with one key: $2^{-129}$ for $2^{64}$ key files.
- **Why there is no factor $u$.** An evaluation of $R$ under a guess counts against the key files that make the salt of its message, and a foreign file tests a guess against one key file:
    - every message under $K$ holds a salt, and $R$ under $K_j$ is replaced at the salts that key file $j$ makes and at no others, so an evaluation of $R$ under a guess at such a message is a guess at the keys of the key files that make its salt, at most $J$ of them;
    - every message under a MAC key, and in format 1.2.0 every message under a tweak key, holds the salt of its file, so a guess of such a key is a guess at the keys of the instances of one salt;
    - a file submitted is checked under the key of the key file that it is submitted to, so a foreign file tests a guess against that key file and no other.
- **The factor $\delta$ is gained by an attack.** A search for the key of a block at the nonce of the most files computes the block function with $\pi$ at the state of the first block with that nonce and a guessed key, and compares the first 32 bytes with the keystream of the first block of each of those files, which a known plaintext gives. One call tests a guess against all of them, and $p$ calls meet one of their keys with probability about $\delta p/2^{256}$. [tools/toy_format.py](tools/toy_format.py) runs that search with keys of 12 bits and eight files of one block over seven nonces, where $\delta$ is 3.64: its guesses meet a key in 0.16 of the runs, against 0.0625 for a search against one block and 0.23 for $\delta p/2^{12}$. What the search finds is the key of one block, which opens that block and nothing else (section 7.1).
- **The factor $\eta$ is a count, and no attack known here gains it.** At a salt that $J$ key files make, a guess at a message with the salt is a guess at $J$ keys and meets one of them with probability $J/2^{256}$, as the derivation counts. A test of the guess needs a value of each of the $J$ key files, though: the tag of one of its files, over a body with the nonce of that file, or a block of one of its files, at the nonce of that file. A search at that salt therefore takes $J+1$ evaluations or more for a guess, of $R$ or of $\pi$, and reaches about $J(q_h+p)/\big((J+1)\,2^{256}\big)$, below $(q_h+p)/2^{256}$, the terms of one key file. Files of two key files share a test only with one salt and one nonce, which a pair of them has with probability about $2^{-224}$. [tools/toy_format.py](tools/toy_format.py) runs that search with keys of 12 bits, eight key files and seven salts, where $\eta$ is 3.64: its guesses meet a key at the rate that the derivation counts, and its advantage is 0.08, against 0.13 for $q_h/2^{12}$ and 0.46 for $\eta q_h/2^{12}$.
- **A foreign file tests about one guess.** The term $q_f/2^{242}$ comes from the largest value of $c+w+2+2m'$, $9902+2J$ with $m\le 99$: the keys at which the attacker's evaluations reach the tag of the file, and values that it cannot see, two for every key file that makes the salt of the file and two more. For $q_h\le 2^{128}$, $m\le 2$ except with a probability below $2^{-130}$, and the term is $(8+2\eta)\,q_f/2^{256} + 2^{-130}$ instead: about $11\,q_f/2^{256}$ for $2^{64}$ files in all. In [tools/toy_format.py](tools/toy_format.py), with keys of 8 bits, a foreign file of format 1.2.0 built against every value of $R$ at its body passes with a probability of 0.019, where the count is 0.061, and one of format 1.0.0 with 0.019, where the count is 0.036. A file submitted is judged by the key holder's program, so the $q_f$ files are data, not work.
- **No term of the salts alone.** The bound has no term for files that share a salt, within a key file or between key files, and none for a key file that makes the salt of a foreign file submitted to it before; files of several key files with one salt cost the factor $\eta$. Two files of one key file with one salt have one key for their blocks at each number and two nonces, so their blocks have two states, as blocks under two keys do (section 7.4); sections 3.1 and 3.2 leave out the runs in which two files draw one salt, with a term of about 1/2 for $2^{64}$ files. A salt and a nonce drawn twice cost the last term, $2^{-97}$ for $2^{64}$ files: two such files with one message are one file, as section 7.4 says, and [tools/toy_format.py](tools/toy_format.py) shows at toy sizes that an attacker who has one message encrypted again and again reaches about that term. The number of files is limited near $2^{112.5}$, by the salts and the nonces together.
- **Integrity rests on HMAC-SHA-256 alone.** By steps 1 to 3, a key file accepts a file that it did not make, of either format, with probability at most $\big(\eta(q_K+q_{mac})+q_d\big)/2^{256} + q_f/2^{242} + 2^{-268} + u(u-1)/2^{257} + q(q-1)/\big(2^{257}(2^{128}-1)\big)$, for any number of key files, files and blocks, whether or not files share salts or nonces.

**What the bound does not cover.**

- **Files of format 1.0.0 made.** Every file of format 1.0.0 puts the same messages to its tweak key, so step 4a has no counterpart for them: an evaluation of $R$ at the message of a block is a guess at the tweak keys of all such files at once (section 3.2). Sections 3.1 and 3.2 bound them, for one key file. Files of format 1.0.0 submitted are within the bound.
- **A quantum computer.** An attacker with one evaluates $R$ and $\pi$ in superposition, as Grover's algorithm does, and the count of this section is of classical evaluations. For such an attacker with classical queries (Q1) the bound of section 3.1 holds for one key file, and the key search of section 4 takes $2^{128}$ iterations.
- **The functions themselves.** The model replaces them. From an ideal compression function of SHA-256, the result of Dodis et al. carries the bound only to about $2^{126}$ evaluations of that function, and the permutation of ChaCha20 has properties that a random permutation does not have (section 3.2).
- **Key files that are not uniform and independent,** such as key files made from one another or from a source with too little entropy.
- **A phrase, superposition queries (Q2), what is outside the two worlds, and review,** as in section 3.1.

## 4. Key search

With no partial-key test (section 3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | ChaCha20 | GroovyChaCha, key file, both formats |
|---|---|---|
| Key bits | 256 | 256: $K$, the key of HMAC-SHA-256 |
| Guesses, classical | $2^{256}$ | $2^{256}$ |
| Grover iterations | $2^{128}$ | $2^{128}$ |
| Cost per guess or iteration | one block function | the tag check: HMAC-SHA-256 for the MAC key and over the file, 9 SHA-256 compressions for the smallest file (section 5.6). The cipher is not needed |
| Data | a known keystream block | one file, any file made with the key file |
| Memory | one state of 64 bytes | a SHA-256 state and a message block, a few hundred bytes |

The search for a 256-bit key is the reference of [NIST](#ref-nist-pqc)'s highest post-quantum category (category 5, defined by the key search on AES-256); GroovyChaCha with a key file of random keys stands at the same $2^{128}$ Grover iterations.

Where the quantum bound of the whole scheme lies:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{128}$ iterations | Grover on 256 bits; every key of a file is an output of HMAC under $K$ (section 3) |
| The tweak key of a file | $2^{128}$ iterations | a 256-bit key; a guess is tested on one known plaintext block, with 4 SHA-256 compressions for $T_0$ and one ChaCha20 block function. It opens that one file |
| The ChaCha20 key of one block | $2^{128}$ iterations | a 256-bit key; a guess is tested on the known plaintext of that block, and the key opens no other block (section 7.1) |
| MAC key | $2^{128}$ iterations | a 256-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{128}$ iterations | by way of the MAC key: Grover on its 256 bits, with the tag of the file as the test. A guessed tag has no test that a quantum computer runs: the key holder's program judges it, one classical file at a time, $2^{256}$ tries. The classical forgery attacks and what they need are in section 6 |
| **Whole scheme, key file** | **about $2^{128}$** | every key of the format has 256 bits |

- This is a cost model of the keys and the tag, not a proof. The MAC key comes from the same secret as the tweaks, so the parts are not independent, and nobody else has reviewed the construction.
- In phrase mode the limit is the entropy of the phrase, halved by Grover (section 9).
- **Unicity.** The tag of a file gives 256 bits of constraint against the 256 bits of $K$, so beside the right $K$ about one wrong $K$ is expected to pass the tag of one file. Every known plaintext block gives 256 bits more, and so does the tag of a second file made with the same key file. One file with one known block decides $K$.

**Many keys at once.** A search machine that is given many keys, each used at the same input, finds one of them at about the cost of the search for one key divided by their number. The saving rests on one function for all the keys: keys that are used at inputs that do not overlap cannot be searched together ([Bernstein](#ref-bernstein-2005-brute), sections 2 and 4). In this format the test of every key has an input of its own, apart from the blocks of files that draw one nonce (the last row below), so $N$ targets share little of a guess, and a search for the first of $N$ keys costs about what the search for one costs:

| Targets | What keeps them apart | What a guess shares between them | Work for the first of them |
|---|---|---|---|
| $K$ of $N$ key files, with one smallest file of each | the salt, which is in every message under $K$ | the two key pads of HMAC under the guess: 2 of the 9 compressions | $2^{256}\cdot(7 + 2/N)$ compressions, against $2^{256}\cdot 9$ for one key file |
| The tweak keys of $N$ files of format 1.0.0, with a known first block of each | the nonce, which is in the input of ChaCha20 | the 4 compressions for $T_0$, whose message is the same in every file | $2^{256}$ block functions and $2^{256}\cdot 4/N$ compressions, against $2^{256}$ block functions and $2^{256}\cdot 4$ compressions for one file |
| The tweak keys of $N$ files of format 1.2.0, with a known first block of each | the nonce, and the salt, which is in the message of $T_0$ | the two key pads of HMAC under the guess: 2 of the 4 compressions for $T_0$ | $2^{256}$ block functions and $2^{256}\cdot(2 + 2/N)$ compressions |
| The ChaCha20 keys of $N$ known blocks | the counter within a file, the nonce between files | nothing, up to $2^{32}$ blocks of a file (section 7.5) and up to about $2^{44}$ files; beyond that, the blocks of files that draw one nonce share a call | $2^{256}$ block functions, as for one block; about $2^{256}/\delta$ with the factor $\delta$ of section 3.3, $2^{254.9}$ for $2^{64}$ files |

$N$ files of one key file are one target: they have one $K$, and a guess is tested on any one of them. For the keys of the blocks, this count is part of the bound of section 3.2 in both formats, with the permutation of ChaCha20 taken as a random permutation; in format 1.2.0 it is part of that bound for the tweak keys too. Section 3.3 makes it part of a bound for the files of format 1.2.0 of many key files, for $K$ and the MAC keys as well, with HMAC-SHA-256 taken as a keyed random function.

## 5. The choice of x: why HMAC-SHA-256

Every key of a file, every tweak and the tag are outputs of one function, HMAC-SHA-$x$. This section sets out what the format asks of it and why $x = 256$.

### 5.1 Requirement 1: a key as long as the ChaCha20 key

Both formats of GroovyChaCha encrypt with ChaCha20, whose key has 256 bits. The key $K$ of the format must therefore be at least as long: $|K|\ge 256$ bits. A shorter $K$ would cap every ChaCha20 key of a file at $|K|$ bits, because every key of a file is a function of $K$ and a search over $K$ finds them all. With $|K| = 256$ the key file of four keys of 16 hexadecimal digits and the 32 bytes of the output of Argon2 match the key of ChaCha20.

### 5.2 Requirement 2: the quantum level of a 256-bit key

Against a quantum computer, Grover's search over a 256-bit $K$ takes about $2^{128}$ evaluations, the level of [NIST](#ref-nist-pqc)'s category 5. 256 bits is therefore the smallest $K$ that does not fall below the 256-bit key of ChaCha20. A longer $K$ would raise the level of the search for $K$ above that of a ChaCha20 key, which the format cannot pass on: every block lies behind a ChaCha20 key of 256 bits, and behind a salt used twice (section 7.4) that key is searched in $2^{128}$ Grover iterations whatever $K$ is.

### 5.3 Requirement 3: a key as long as the output of HMAC

[RFC 2104](#ref-rfc-2104), section 3, says that the key of HMAC should be at least as long as the output $L$ of the hash function: shorter keys are strongly discouraged, because they would decrease the security strength of the function, and keys longer than $L$ are acceptable but do not significantly increase it. With $|K| = 256$ bits the fitting functions are those with $L = 256$: HMAC-SHA-256, or HMAC-SHA-512/256. HMAC-SHA-384 and HMAC-SHA-512 would ask for a key of 384 or 512 bits, and they would give tags of 48 or 64 bytes and outputs of which ChaCha20 can take 32 bytes as a key.

### 5.4 Requirement 4: the tag

The tag has $x$ bits. With $x = 256$:

- guessing a tag succeeds with probability $2^{-256}$ for each try, and every try needs the key holder's program to judge it;
- the generic forgery by an internal collision of HMAC needs about $2^{128}$ tagged messages under one MAC key ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995); section 6);
- every file has its own MAC key, because the salt enters it, and one tag.

The data of the forgery is $2^{128}$ tags under one key, and the format gives one. The work of guessing a tag is $2^{256}$ tries, each one a run of the key holder's program. The tag carries more here than in a scheme whose cipher diffuses: a ciphertext bit that is flipped flips the same plaintext bit, so the tag is the only guard against a targeted change (section 7.3).

### 5.5 Requirement 5: one output, one use

One output of HMAC-SHA-256 is 32 bytes: exactly one tweak, which is exactly one ChaCha20 key, which encrypts exactly one block of 32 bytes. No output is cut into pieces of different use. The mask of the length byte is the first byte of its output; the rest of that output is not used.

| | HMAC-SHA-256 | HMAC-SHA-512/256 | HMAC-SHA-384 | HMAC-SHA-512 |
|---|---|---|---|---|
| Output $L$ | 256 bits | 256 bits | 384 bits | 512 bits |
| Key that RFC 2104 asks for | 256 bits: $K$ as it is | 256 bits: $K$ as it is | 384 bits: more than a ChaCha20 key holds | 512 bits: more than a ChaCha20 key holds |
| Grover on that key | $2^{128}$, the level of a ChaCha20 key | $2^{128}$ | $2^{192}$, above what a ChaCha20 key passes on | $2^{256}$, above what a ChaCha20 key passes on |
| Tag | 32 bytes | 32 bytes | 48 bytes | 64 bytes |
| One output | one tweak: one ChaCha20 key | the same | one ChaCha20 key and 16 bytes without a use | two ChaCha20 keys |
| Test vectors of HMAC in [RFC 4231](#ref-rfc-4231) | yes | none | yes | yes |

### 5.6 Conclusion: x = 256

The format uses HMAC-SHA-256, a key file of 256 bits, 256 bits of output of Argon2, a tweak of 256 bits and a tag of 32 bytes. Of the two functions that meet all five requirements, HMAC-SHA-256 is the one implemented; [RFC 4231](#ref-rfc-4231) gives test vectors for it. SHA-256 and HMAC-SHA-256 are implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104) in [src/sha256.cpp](src/sha256.cpp), and they are checked against the examples of FIPS 180-4 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**. SHA-512 is not in the program.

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

The count follows `Hmac256` in [src/sha256.cpp](src/sha256.cpp), `derive_keys` in [src/keys.cpp](src/keys.cpp) and `unseal` in [src/container.cpp](src/container.cpp): the constructor of `Hmac256` absorbs each key pad in one compression, `mac` finishes the inner hash over the message and the outer hash over the digest, and a guess needs the MAC key and the tag and neither the tweak key nor the mask. The tag of a longer file takes one more compression for every 64 bytes, that is for every two blocks. No time for one guess is measured. Memory: one SHA-256 state of 32 bytes and one block of 64 bytes.

## 6. Attacks on HMAC-SHA-256

A guess of $K$ is tested on the tag (section 4), and every key and every tweak of a file is an output of HMAC-SHA-256. This section says what the scheme gives an attacker of HMAC-SHA-256 to work with, which attacks on it are published, and what each of them needs. The generic results are those of the papers named, for HMAC with a hash function whose chaining state has $l$ bits and whose output has $n$ bits; for SHA-256, $l = n = 256$.

**What an attacker has.** HMAC-SHA-256 runs under three keys, each of 32 bytes, less than the block of 64 bytes of SHA-256, so each is used as it is.

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | three for a file: the tweak key, the MAC key and the mask of the length byte | one for every block of the file | one for a file |
| Input | a label and the salt: 38 or 40 bytes | a label and a block number: 32 bytes | header and ciphertext: 68 bytes or more |
| Who chooses the input | nobody: the labels are fixed and the salt is random | nobody: the label is fixed and the number is that of the block | nobody: at offset 8 it holds the random salt and nonce, 224 bits, and then ciphertext |
| Output | never visible: two outputs are used as keys, and the mask is XORed onto a byte inside the encrypted last block | never visible: every tweak is the key of a ChaCha20 instance, and an attacker sees keystream of it at most (section 7.1) | the tag, visible |
| Files under one key | key file: every file made with that key file. Phrase: one, because the salt enters Argon2 | one, because the salt enters the tweak key | one, because the salt enters the MAC key |

An attacker therefore has tags, one for each file, on messages that nobody chose, and no other output. Having plaintext of his choice encrypted does not change that: salt and nonce are drawn inside the sealing routine, and every ciphertext block is the plaintext XORed with keystream under a key that he does not know (section 3).

**Generic attacks.** These hold for HMAC with any hash function of the same construction.

| Attack | Work | Data | Memory | Gives |
|---|---|---|---|---|
| Key search (section 4) | $2^{256}$ guesses; $2^{128}$ Grover iterations | one file | a few hundred bytes | the key |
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
- **Under $K$ and the tweak key.** All of these attacks work from tags. Under $K$ and under the tweak key no output is visible, so they have nothing to work from (section 7.1).
- **Related keys.** The keys have 32 bytes and the block of SHA-256 has 64, and no key of the scheme stands in a fixed relation to another.
- **Quantum attackers.** Files are classical data, so the setting is Q1 and no quantum oracle exists. [Song and Yun](#ref-song-yun-2017) (CRYPTO 2017) prove that HMAC is a pseudorandom function against quantum queries as well if the compression function is one. What remains is Grover on the key, $2^{128}$ iterations (section 4).
- **What a forgery would be worth.** None of the forgery attacks gives $K$ or a plaintext. The MAC key is an output of HMAC under $K$, so finding $K$ from it is the key search again. A forger could have ciphertext of his making decrypted by the key holder, which the tag check otherwise prevents; with a stream cipher that includes a known plaintext block changed into a text of the forger's choice (section 7.3).

**SHA-256 itself.** [SHA-256](#ref-fips-180-4) has 64 steps. The published attacks on the hash function reach:

| Attack | Steps of 64 | Work, data and memory |
|---|---|---|
| Collision | 31 in practice ([Li, Liu, Wang, Dong and Sun](#ref-li-2024-31), ASIACRYPT 2024; before it [Li, Liu and Wang](#ref-li-liu-wang-2024), EUROCRYPT 2024, with $2^{49.8}$ time and $2^{48}$ memory) | no key and no oracle: a collision of the unkeyed function |
| Semi-free-start collision, with an initial value of the attacker's choice | 39 in practice ([Li, Liu and Wang](#ref-li-liu-wang-2024)) | the same |
| Collision with a quantum computer | 38 ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021), CRYPTO 2021; ePrint 2021/292) | the same |
| Preimage | 45, at $2^{255.5}$; 52 for the compression function alone ([Khovratovich, Rechberger and Savelieva](#ref-khovratovich-2012), FSE 2012) | the same |

The proofs named above ask of the compression function that it is a pseudorandom function. They do not ask that collisions are hard to find ([Bellare, 2006](#ref-bellare-2006)), and a collision of reduced SHA-256 needs no key. No attack on HMAC-SHA-256 with the full hash function that costs less than the generic ones is known here.

**Beside the mathematics.**

- **A phrase.** In phrase mode a guess of the phrase is tested on the tag after one run of Argon2. The tag is only the test; the cost is that of the phrase (section 9).
- **Measurements of the machine.** [Lecomte, Maillard, Moran, Renault and Smith](#ref-lecomte-2026) (TCHES 2026; ePrint 2026/2071) describe a key recovery for HMAC-SHA-256 from side-channel measurements that needs neither control nor knowledge of the input, and evaluate it with an electromagnetic probe on a microcontroller. Such an attack needs a probe at the processor while it computes. The SHA-256 of this program ([src/sha256.cpp](src/sha256.cpp)) is checked against [RFC 4231](#ref-rfc-4231) and for branches and memory addresses that depend on a secret (section 8.3). Those checks do not cover power or electromagnetic measurements.

**Taken together.** The cheapest published attack on HMAC-SHA-256 that reaches the content of a file is the key search of section 4: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file and a few hundred bytes of memory. Everything published below that figure is a forgery or a distinguisher. **It needs tagged messages of about $2^{128}$ SHA-256 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The format gives one tag per MAC key, on a message that nobody can choose.**

## 7. The single ChaCha20 layer and the tweak

### 7.1 What a file shows of ChaCha20

Known plaintext gives, for every block, the first 32 bytes of one keystream block:

$$z_i = m_i\oplus c_i = \mathrm{G}(T_i,\; i \bmod 2^{32},\; \nu),$$

for a key $T_i$ that the attacker does not know, at a nonce and a counter that he knows. That is all. In the terms of [RFC 8439](#ref-rfc-8439), section 2.3, the state of 16 words holds four constants, the eight words of the key, the counter and the three words of the nonce; the block function runs 20 rounds on it and adds the input state to the result. The 32 bytes are the words 0 to 7 of that sum: the first four words of the state after the rounds with the public constants added, and the next four with the first half of $T_i$ added. The words 8 to 15 are never used and are wiped ([src/groovychacha_cipher.cpp](src/groovychacha_cipher.cpp)); section 10.5 has the state word by word. The consequences, each with its three costs:

- **One instance, one input, half a block.** Every $T_i$ is the key of one block function call, so an attacker has at most 256 bits of keystream of an instance, at one input. He has no second input under the same key, in this file or in any other, because the salt enters the tweak key, and in format 1.2.0 the message of every tweak as well. The published attacks on reduced-round ChaCha compare whole keystream blocks under one key at pairs of inputs (section 7.2).
- **The key of a block can be searched, and the search opens nothing.** A guess of $T_i$ is tested by one block function against the known $z_i$. **Work**: $2^{256}$ block functions; $2^{128}$ Grover iterations. **Data**: the plaintext of the block. **Memory**: negligible. With the whole plaintext of the block known, the search finds $T_i$ and, since 256 bits of keystream stand against 256 bits of key, about one further key that fits. $T_i$ is the key of no other block, and as an output of a PRF it says nothing about another tweak. With $b$ bits of the block known, about $2^{256-b}$ keys fit, and they narrow the rest of the block only as far as a random function from 256 bits to 256 bits fails to reach every value: such a function takes a fraction $1 - 1/e$ of the values, so the search excludes about a fraction $1/e$ of the candidates for the unknown part.
- **Many blocks do not make that search much cheaper.** A block function call tests one guess against the blocks that have its nonce and its counter. Within a file the counter is the block number, so that is one block, or $\lceil n/2^{32}\rceil$ blocks in a file of more than $2^{32}$ blocks, 128 GiB; across files the nonces differ, unless two files draw one, with probability $1/(2^{96}-1)$ for a pair. Up to about $2^{44}$ files a call meets about one block, and for $2^{64}$ files the most files with one nonce are about 2 (the factor $\delta$ of section 3.3, 2.17). With one input for all $N$ blocks, one call would test a guess against all of them, and the key of some block would be found after about $2^{256}/N$ calls: the search for many keys at once of section 4.
- **The tweak key of a file can be searched with a known block.** A guess of $K_{tw}$ gives $T_0$ in 4 SHA-256 compressions, in both formats, and is tested by one block function against a known $z_0$. **Work**: $2^{256}$ guesses; $2^{128}$ Grover iterations. **Data**: one known block. **Memory**: negligible. It gives the tweaks of that one file. This is the search for a 256-bit key again, the level of the search for $K$, which opens every file.
- **The tweaks stay hidden.** To learn $T_i$ without a search the attacker would have to compute the key of ChaCha20 from half a keystream block, which under the standard assumption on ChaCha20 costs no less than the search (section 10.4). So no output of HMAC-SHA-256 under $K$ or under the tweak key reaches him: he sees only what ChaCha20 makes of them. Compare the simplest construction, HMAC output XORed onto the data, which gives a byte of HMAC output for every known byte of plaintext. Under the PRF assumption this adds nothing; it matters only if HMAC-SHA-256 has a property that needs known outputs to be used, and none is known (section 6).

### 7.2 Why one key for every block leaves the published attacks without data

Every published attack on ChaCha with fewer rounds is differential-linear (section 10.2). It compares keystream blocks under the **same** key at two inputs that differ by a difference in the counter and nonce words that the attacker chose, and it counts a bias over many such pairs; a key recovery also computes rounds backwards from each whole keystream block under a guess of part of the key ([Xu et al.](#ref-xu-2024), section 2.4). The format gives none of these things:

| What the attacks use | What the format gives |
|---|---|
| Two keystream blocks of one key | one: $T_i$ is the key of one block function call, in this file and in every other, because the salt enters the tweak key, and in format 1.2.0 the message of every tweak as well |
| A chosen difference between two inputs | no choice: the counter is the block number, and the nonce is drawn inside `seal` |
| Many such pairs, $2^{27}$ to $2^{128}$ blocks of one key for a key recovery | none |
| Whole keystream blocks, to compute backwards from | the words 0 to 7 of the 16; the words 8 to 15 never leave the program (section 10.5) |
| For an attack with related keys, keys in a relation that the attacker knows | keys that are independent outputs of a PRF |

There is no pair to analyse, in this file or in any other. The same holds in Q2: a superposition query to the encryption draws a fresh salt and nonce, so it reaches keys that are never used again (section 7.6). A search for many keys at once finds little to share either, because the test of every key of the format has an input of its own, apart from files that draw one nonce (sections 3.3 and 4).

This depends on the salt and the nonce being fresh for every encryption, which [src/container.cpp](src/container.cpp) enforces: both are drawn inside `seal`, and no interface accepts them from a caller (section 1). Behind a salt used twice two blocks of one key exist, at two nonces whose difference nobody chose (section 7.4).

| Attack on ChaCha20 through the format | Work | Data | Memory |
|---|---|---|---|
| Differential-linear key recovery or distinguisher, 7 to 7.5 of the 20 rounds | — | pairs of whole keystream blocks of one key at a chosen input difference; the format gives half a block per key, at one input | — |
| Search for one of $N$ keys at once | — | $N$ keys used at one input; the test of every key of the format has an input of its own, up to $2^{32}$ blocks of a file and about $2^{44}$ files in all (sections 3.3, 4 and 7.5) | — |
| Key search on one block (section 7.1) | $2^{256}$ block functions; $2^{128}$ Grover iterations | the plaintext of that block | negligible |

### 7.3 The cipher layer

**No diffusion and no chain.** A stream cipher XORs: bit $q$ of $c_i$ depends on bit $q$ of $m_i$ and on the keystream, and on nothing else of the message. Someone who changes a bit of the ciphertext changes the same bit of the plaintext, and someone who knows a plaintext block can turn it into any block of his choice, $c_i' = c_i\oplus m_i\oplus m_i'$, without a key. **The tag is the only guard against that**: it covers the header and every block and is checked before anything is decrypted (section 8), so a changed file is error 13 and nothing of it is decrypted. Making a changed file pass is the tag forgery of section 6: one success in $2^{256}$ tries, or about $2^{128}$ tags under one MAC key.

**Without the tweak, ChaCha20 remains.** Should the rule of one instance per block ever fail, the blocks concerned fall back to ChaCha20 as it is normally used:

| | What protects the blocks | Work | Data |
|---|---|---|---|
| A salt used twice, with two nonces (section 7.4) | ChaCha20 under one key at two nonces: key search | $2^{256}$; $2^{128}$ Grover iterations | a known block of one of the two files |
| A salt and a nonce used twice (section 7.4) | a key and a nonce used twice, which no use of ChaCha20 withstands: the same keystream on two texts | one XOR | the two files |

The format therefore does not allow the tweak or the randomisation to be switched off, and the tests check that two encryptions share neither salt, nonce nor first block **(tested)**.

### 7.4 A salt used twice

A tweak is used twice only when two files have the same tweak key, which needs two files made with one key file and the same random salt of 128 bits. Among $N$ files of one key file that happens with probability about $N^2/2^{129}$: about $2^{-65}$ for $2^{32}$ files, and an even chance near $2^{64}$ files. In phrase mode the salt enters Argon2 as well, and two files share a $K$ only with the same phrase and the same salt.

If it happened, the two files would share every key and every tweak, and their nonces would differ. That holds in both formats: one salt gives one tweak key, and in format 1.2.0 the same messages as well, so the tweaks are equal. Blocks at equal positions would then be encrypted under one ChaCha20 key and one counter with two nonces:

$$c_i = m_i\oplus \mathrm{G}(T_i, i, \nu),\qquad c_i' = m_i'\oplus \mathrm{G}(T_i, i, \nu').$$

- **What protects them.** ChaCha20 with one key and distinct nonces, which is its standard use: the two keystreams are unrelated as long as ChaCha20 under a uniform key is a PRF of nonce and counter. That assumption replaces the generator of section 3 for those blocks.
- **What an attacker has.** Two half keystream blocks of every key $T_i$, at two nonces whose difference nobody chose. The attacks of section 10.2 reach 7.5 of the 20 rounds with at least $2^{27}$ whole blocks of one key at chosen differences.
- **Key search.** A known block of one file now gives the key of the block at the same position of the other: $2^{256}$ block functions, **$2^{128}$ Grover iterations**, for every block apart, with the two files as data and negligible memory. The search for the tweak key (section 7.1) opens both files at the same level.
- **The tag.** The two files share the MAC key, so two tags under one key exist.

**The same nonce as well.** Two files of one key file share the salt and the nonce with probability $2^{-224}$ per pair: about $N^2/2^{225}$ among $N$ files, $2^{-161}$ for $2^{32}$ files. Their keystreams would be equal, block for block, and $c_i\oplus c_i' = m_i\oplus m_i'$ would show the XOR of the two plaintexts without any work. This is a key and a nonce used twice, which no use of ChaCha20 withstands, and the 96 random bits of the nonce are what stand before it once a salt is shared.

### 7.5 Equal tweaks and equal inputs within one file

Within one file the tweaks are independent 256-bit values. Two blocks have the same tweak, $T_i = T_j$, at the rate of random 256-bit values: **an even chance needs about $2^{128}$ blocks, $2^{133}$ bytes, in one file**, and a file is read into RAM as a whole. Even then the two keystreams differ, because the counters differ, unless $i\equiv j \pmod{2^{32}}$.

The counter is the block number modulo $2^{32}$, so in a file of more than $2^{32}$ blocks, 128 GiB, the blocks $i$ and $i + 2^{32}$ run ChaCha20 at the same nonce and counter. Their keys differ, so no keystream repeats; the cipher is checked against known answers on six blocks from block $2^{32}-3$ on **(tested)**. What the wrap changes is the count of section 7.1: one block function call can then test a guess against $\lceil n/2^{32}\rceil$ blocks.

Equal ciphertext blocks say nothing: $c_i = c_j$ means $m_i\oplus m_j = z_i\oplus z_j$, with a right-hand side made under two unknown keys, and happens by chance with probability $2^{-256}$ per pair.

### 7.6 Period finding and superposition queries

The quantum attacks that find a hidden period ([Simon](#ref-simon-1997); [Kaplan, Leurent, Leverrier and Naya-Plasencia](#ref-kaplan-2016-period), CRYPTO 2016, on CBC-MAC, GCM and other modes; known here from the abstract) work on a keyed function of an input that the attacker chooses, in which a secret value is XORed onto that input, as a tweak or a whitening key around a block cipher is. **This format has no such function.** The tweak is the key of ChaCha20, the message never enters the cipher, and the only inputs of the cipher are the key, the block number and the nonce, none of which a caller sets. The attacks of this kind have nothing to work on.

A superposition query to the encryption (Q2) would meet a keystream that is computed without the message: the query draws a fresh salt and nonce, the program computes classical keystream under fresh keys, and the message is XORed with it. [Anand, Targhi, Tabia and Unruh](#ref-anand-2016) show for the counter mode of a block cipher, which has this shape, that it stays secure under superposition queries if the cipher is a PRF against classical queries (known here from the abstract). That is a statement about that mode and not a proof for this scheme. HMAC under superposition queries is in section 6. The sensible assumption is that no such oracle exists: files are made by the key holder's machine only.

## 8. Mode properties, key derivation and side channels

| Property | Result |
|---|---|
| Determinism | Random salt, nonce and padding: the same message encrypts to unrelated ciphertext **(tested)**. |
| Padding | Always at least one byte and at most one block (`pad32`): random fill, and a last byte that holds the number of data bytes of the last block (0 to 31) in its low five bits and three random bits above them, XORed with the mask $\lambda$. The mask adds nothing to the security, since the length byte is inside the encrypted and authenticated block. `unpad32` runs only after authentication and wipes what it removes. |
| Integrity | Encrypt-then-MAC with HMAC-SHA-256 over header and ciphertext, compared in constant time (`ct_equal`), checked before any decryption. Truncation, a changed byte anywhere, another magic, the magic or the tag lines of the other format and a wrong key all fail with error 13 **(tested)**. |
| Oracles | Every failure of a container returns the same error 13, so there is no padding or length oracle. The checks of magic, size and KDF bytes fail before the KDF runs and are therefore faster, but they depend only on public data. |
| KDF bytes and denial of service | In phrase mode the KDF runs before the tag can be checked, since the MAC key comes from it. Decryption accepts only the two sets of KDF bytes that encryption writes (`kdf_written`), so a file cannot make a guess cheap for whoever opens it, and it cannot ask for more than the default work: 2 GiB and 6 passes of Argon2i, or 2 GiB and 1 pass of Argon2id. Any other bytes are error 13 before Argon2 runs **(tested)**. The memory is checked against what the machine has before it is allocated (error 7). |
| Error propagation | Moot: damaged data is rejected whole. At the cipher level, as in any stream cipher, one flipped bit in $c_i$ flips exactly the same bit in $m_i$ and nothing else, which is why the MAC is required (section 7.3). |
| Repeated blocks | Equal plaintext blocks give unrelated ciphertext blocks, because every block has its own key **(tested)**. |
| Equal tweaks | about $2^{128}$ blocks in one file for an even chance, and the counter still differs (section 7.5). |
| Data ceiling | The program reads the whole file into memory, so the practical limit per file is RAM. The counter wraps after $2^{32}$ blocks, 128 GiB, under keys that differ (section 7.5). |
| Timing of the cipher | ChaCha20 is either the vector code (AVX2 on x86-64, NEON on arm64), chosen at run time, or the portable code ([src/chacha20.cpp](src/chacha20.cpp)): additions, XORs and rotations by fixed amounts, with no table, no branch and no memory address that depends on key or data. Both give the same bytes **(tested)**. On arm64 the data-independent timing mode (DIT) is switched on where the CPU has it. Encryption and decryption time depends only on the size of the file. |
| Cost | One ChaCha20 block function per block, one HMAC-SHA-256 call per block for the tweak (two compressions with the pad states computed once, in both formats: the 48-byte message of format 1.2.0 fits one block of SHA-256 with its padding, as the 32 bytes of format 1.0.0 do), half a compression per block for the tag, and one XOR of 32 bytes per block. |
| Memory hygiene (Linux) | Core dumps are off (`RLIMIT_CORE` 0) and the process is not dumpable (`PR_SET_DUMPABLE` 0), so a crash leaves no core file and processes of the same user cannot read its memory. Every buffer that holds data or a secret is wiped by its allocator before it is released, so growth leaves no stale copy; blocks of 64 KiB and more get a mapping of their own that is excluded from core dumps (`MADV_DONTDUMP`). The key file and the phrase are read without stdio into locked memory (`mlock`, as far as `RLIMIT_MEMLOCK` allows) that is wiped. Keys, tweaks, keystream, the keyed HMAC states and the KDF intermediates are wiped in destructors or where they are used, on error paths too: a failure is an exception that unwinds to `main`, so the destructors run. A window of the stack is locked and wiped before the program ends (`lock_stack`, `scrub_stack`), and the process ends with `_exit`. The 2 GiB of Argon2 are a `memfd_secret` mapping when the kernel has it (Linux 5.14 and later) and the limits allow, which the kernel never swaps and removes from its own direct map; otherwise they are locked with `mlock` where the limit allows, and else they can be swapped out, which `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` makes error 15. The residue scan of the end-to-end test searches the memory of the exited process, after encryption, decryption and a failed authentication: the phrase, the text and bytes of the key file, the plaintext, and for a container the tweak key and its keyed HMAC state, the MAC key, the tweak of block 0 and the two halves of its keystream block are found nowhere, and a control mark on the heap and on the stack is found **(tested)**. Root, a debugger with the rights for it and hibernation, which writes all RAM to disk, are outside what any of this stops; encrypted swap closes the gap of a table that is not locked. |
| Memory hygiene (Windows) | The same allocators, wiping and stack window, with `VirtualAlloc` and `VirtualLock` (after raising the working set) in place of `mmap` and `mlock`; there is no `memfd_secret`, so the 2 GiB of Argon2 are locked where the working set allows and can be paged out otherwise (`requirelock` makes that error 15). Blocks of 64 KiB and more, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps. The access list of the process and of its thread gives the owner no right to read or write its memory, and mitigation policies forbid code generated at run time, extension points, remote images and child processes. The process ends with `TerminateProcess`. The residue scan runs on Windows with the scan binary, which searches the committed private memory of the exited process (`VirtualQuery`) for the same values; the end-to-end test checks this on the Windows runners. An administrator and a process with the debug privilege are outside what any of this stops. |
| Memory hygiene (macOS) | The allocators, wiping and stack window of Linux, with `mlock` as far as the system allows; there is no `memfd_secret`, so the 2 GiB of Argon2 are locked where the system allows and can be paged out otherwise (`requirelock` makes that error 15). Core dumps are off (`RLIMIT_CORE` 0), the process denies debuggers (`PT_DENY_ATTACH`), and the program is signed with the hardened runtime and without `get-task-allow`, which refuses injected libraries. The output file carries its temporary name from the start: macOS has no files without a name. The residue scan runs on macOS with the scan binary, which searches the readable and writable regions of the exited process (`mach_vm_region`) for the same values; the end-to-end test checks this on the macOS runners. Root is outside what any of this stops. |
| CRC-32 (e-mail form) | Unkeyed, detects damage in transmission only. The HMAC is the authentication. |

### 8.1 The salt and the keys of a file

- **All three keys from all of $K$.** $K_{tw}$, $K_{mac}$ and $\lambda$ are outputs of HMAC-SHA-256 under the 32 bytes of $K$ at three inputs that differ in the label, each with the salt. Every key depends on every bit of $K$ and on the salt; two files never share a key unless they share a salt (section 7.4). The keys are checked against an implementation that shares no code with the program **(tested)**.
- **The salt.** 16 bytes, random for every file and covered by the tag. It is what separates the keys of one file from those of every other file made with the same key file: with the block number it makes every tweak, and so every ChaCha20 key, a value of its own. In format 1.2.0 the salt is also in the message of every tweak, so the tweaks of two files are made from different messages whatever their tweak keys (sections 3.2 and 3.3). In phrase mode the salt changes $K$ as well; including it again is harmless.
- **The nonce.** 12 bytes, random for every file and covered by the tag. It keeps the files apart in the input of ChaCha20: a call of the block function tests a guess of a key against the blocks that have its counter and its nonce: one block up to about $2^{44}$ files, so a search for many keys at once gains nothing there, and for $2^{64}$ files a factor of about 2, at most $\delta = 2.17$ (sections 3.2, 3.3 and 4). Without it, the blocks with one number would share an input in every file. Behind a salt used twice it keeps the keystreams of the two files apart (section 7.4).
- **Separate keys.** $K$ keys HMAC and nothing else. ChaCha20 gets outputs of HMAC under the tweak key, and the tag is computed under a further output of $K$. No key bytes are used by two primitives, and a key of one use says nothing about the key of another under the PRF assumption.
- **The key file.** Four keys of 16 hexadecimal digits, one per line, the first word of a line; the rest of the line is a comment, empty lines and lines that start with `;` are skipped, and what follows the fourth key is not read. All 256 bits count. Decoding a digit has no branch and no table index that depends on it (`hex_digit`) **(tested)**. A key file that cannot be read this way is error 5, which names the file and never its contents.
- **The cost of the derivation.** Eight compressions of SHA-256 for a file: two for the key pads of $K$ and two for each of the three keys.

### 8.2 The per-block tweak

The tweak of a block is the ChaCha20 key of that block, $T_i$, a PRF output of the key, the salt and the block number. The choices behind it:

- **The tweak in the state, not on the data.** A mask XORed onto the data on both sides of a keystream XOR cancels (section 3). Of the three inputs of ChaCha20, the key is the one that is secret and as wide as an output of HMAC-SHA-256; nonce and counter together have 128 bits.
- **A block as long as the key.** One output of HMAC-SHA-256 is one key, and one key encrypts 32 bytes. A key therefore makes half a keystream block and no more, and a search for it opens nothing else (section 7.1). With a tweak of 128 bits in the place of nonce and counter, every block of a file would run under one ChaCha20 key at secret inputs, two blocks would share an input after about $2^{64}$ blocks, and no room would be left for a nonce.
- **Secret and independent keys.** Every $T_i$ is a fresh PRF output, so no two blocks have keys in a known relation, within a file or across files. This costs one HMAC call for every block.
- **The counter is the block number.** The position runs through the file in the input of ChaCha20 as well as in the tweak, so the blocks of a file run at different inputs, and one block function call tests a guessed key against one block and not against all (section 7.1).
- **The salt in the message of the tweak (format 1.2.0).** The tweak key already depends on the salt, so for one file the salt in the message adds nothing. It keeps the messages of the tweaks of different files apart, and that lets the bound of section 3.2 replace all tweak keys at once: format 1.2.0 reaches 1 at a work of about $2^{254}$, format 1.0.0 at about $2^{250}$. For the same reason section 3.3 bounds the files of format 1.2.0 of many key files, and not those of format 1.0.0. The 16 bytes make the message 48 bytes, which still fits one block of SHA-256, so a tweak costs two compressions in both formats and the speed is the same (section 13).
- **No file-wide cipher key.** A file key XORed with the tweak would add no strength: under the PRF assumption the tweak is uniform already.
- **The first 32 bytes of the keystream.** The block is encrypted exactly as RFC 8439, section 2.4, encrypts a 32-byte message, so the standard and its test vectors apply as they stand.
- **Domain separation.** Every use of HMAC under one key has a label of its own: the name of the format and a word (`tweak`, `mac`, `pad` under $K$, `block` under the tweak key). No two uses under one key ever have the same input. Format 1.2.0 is a later format with another name in its labels, so a key file gives it keys unrelated to those of format 1.0.0.
- **No chaining.** XORing the previous ciphertext block, which is public, into a keystream XOR would add nothing. Equal plaintext blocks give unrelated ciphertext blocks through the keys alone.

**Tested.** The unit tests in [test/test_primitives.cpp](test/test_primitives.cpp):

- encrypt the blocks $A, B, A$ in each format and require blocks 0 and 2 of the ciphertext to differ in at least 80 of 256 bits;
- require the keystreams of blocks 0 and 1 to differ in at least 80 of 256 bits, and the tweaks of block numbers that differ in any one of the 8 bytes of the number to differ in at least 80 of 256 bits;
- require a changed bit of the tweak key or of the nonce to change at least 80 of the 256 bits of a ciphertext block, in both formats;
- require a changed bit of the salt to change at least 80 of the 256 bits of a tweak of format 1.2.0 and none of a tweak of format 1.0.0 under one tweak key, and the keys and the tweaks of the two formats to differ in at least 80 of 256 bits;
- require one changed bit of a ChaCha20 key to change between 192 and 320 of the 512 bits of the keystream block;
- seal the same plaintext twice and require the two containers to share neither salt, nonce nor first block.

### 8.3 Side channels: constant-time verification

**Tested, not proved.** The tests with the label `constant-time` check, for ChaCha20 (the portable code and the vector code), SHA-256, HMAC, BLAKE2b, the comparison of tags, `hex_digit`, the derivation of the keys, the cipher with its tweaks, `pad32`, `seal`, what `unseal` does before the plaintext is public, Argon2i and the canonical form of a phrase: (1) with Valgrind's Memcheck, secrets marked as uninitialised, that no conditional jump and no memory address depends on them, with g++ and clang++ at -O0, -O2 and -O3, and that a deliberate leak is caught (`ct_valgrind`, `ct_valgrind_detects_a_leak`); (2) that `hex_digit` has no conditional branch and the functions that make the canonical form of a phrase no division instruction (`ct_branches`); (3) with `GROOVYCHACHA_TIMING_TESTS=ON`, a statistical timing test ([Welch's t](#ref-welch), fixed against random inputs) that fails when $|t| > 10$ in all three rounds (`ct_timing`). This shows that the compilers used did not introduce a branch or a data-dependent address and that no timing difference of the size these tests can resolve exists on the machines they run on. It does not cover other compilers, other CPUs or microarchitectural effects below the noise. Valgrind and the timing test run on native builds; under emulation they do not run, or mean nothing. The workflow `constant-time.yml` runs them on GitHub's runners when the code they check changes: `ct_valgrind` and `ct_branches` on Linux x86-64 and arm64 with both compilers at the three levels, and `ct_timing` on Linux, macOS and Windows, x86-64 and arm64. Locally, arm64 runs under QEMU and gets only `ct_branches`. Out of scope by design: Argon2id (section 9) and `unpad32`, which runs after authentication on a length that the size of the output shows anyway.

## 9. The phrase: Argon2i and Argon2id with 2 GiB

- **Canonical form.** The phrase is first brought into a canonical form, which is part of the file format: it must be well-formed UTF-8 without control characters; it is normalised to NFKC ([Unicode 18.0.0](#ref-unicode)) with the default-ignorable code points removed; a byte order mark, a carriage return and trailing spaces are removed. At least 20 and at most 1000 code points must be left, and the line that is read holds at most 16000 bytes. The same rules hold for encryption and decryption, so a phrase gives the same keys on every system however it is typed: composed or decomposed accents, full-width forms, the kinds of space. Case and look-alike characters are not merged. An attacker who guesses phrases never had to try those spellings apart, because a guess is a text too. A phrase of random printable ASCII is not changed at all.
- **Argon2.** Argon2 ([RFC 9106](#ref-rfc-9106), version 0x13) over the canonical phrase and the 16-byte salt gives the 32 bytes $K$; from $K$ on everything is as with a key file. The implementation is the project's own, with BLAKE2b, and passes the vectors of RFC 9106 for both variants and vectors of the reference implementation **(tested)**.
- **Parameters.** $m = 2^{21}$ KiB (2 GiB) and $p = 4$ lanes for both variants. Argon2i, the default, has $t = 6$ passes (header bytes `15 06 04 01`); Argon2id has $t = 1$ pass (`15 01 04 00`), the first recommendation of [RFC 9106](#ref-rfc-9106), section 4. The lanes are computed one after another.
- **The two variants.** A phrase goes through Argon2i unless the word `argon2id` or `GROOVYCHACHA_ARGON2ID=1` asks for Argon2id when encrypting; `argon2i` and `GROOVYCHACHA_ARGON2I=1` name the default. A word goes before a variable, and with both variables set Argon2i is used. The variant is byte 7 of the header and an input of Argon2's initial hash, so the two variants give different keys for the same phrase and salt, and the tag covers the byte. Decryption reads the variant from the header. **Why six passes:** [RFC 9106](#ref-rfc-9106), section 7.2, gives the best known time-memory attacks on Argon2i, a reduction of the time-area product by a factor of 3 for 3 passes at 1 GiB, growing by about 0.5 with every doubling of memory, and says that the passes must exceed the binary logarithm of the memory minus 26 to prevent them completely. With memory counted in bytes ($2^{31}$) that is more than 5, so $t = 6$; the RFC does not state the unit, so this is the reading that is safe either way. For Argon2id with one pass the best known attack, the low-storage attack on its first half together with the ranking attack on its second half, reduces the time-area product by a factor of about 2.1 (the same section of the RFC). Argon2i is the default because it addresses its memory independently of the phrase, which a machine that shares its processor with code that its owner does not trust needs (below).
- **Work per guess.** $t\cdot m$ block compressions, $6\cdot 2^{21}$ with Argon2i and $2^{21}$ with Argon2id, each two BLAKE2b-style rounds over 1 KiB, plus a few BLAKE2b hashes and the 9 SHA-256 compressions of the tag check. A run of the program with a phrase takes about 7.7 s with Argon2i and about 1.9 s with Argon2id (section 13). **Memory per guess: 2 GiB.** **Data: one file.** All output bytes come from the same memory-hard computation, so a test through the structure of the plaintext saves nothing.
- **Memory-hardness.** An attacker who keeps less than the full 2 GiB must recompute the missing blocks; for Argon2i the six passes are what stands against the known trade-offs. A GPU or ASIC must give every parallel guess its own 2 GiB and its own memory bandwidth, which removes most of the advantage over a CPU that a cheap hash-based KDF would give. **Here memory is a cost that the attacker pays for every guess in parallel: $2^{30}$ guesses at once need $2^{61}$ bytes of RAM.**
- **Strength.** The number of guesses times that cost. The 20 code points of the minimum are set for random input: 20 printable ASCII characters carry about 131 bits, and 39 carry 256 (6.57 bits each), as do about 20 Diceware words. English text carries about 1 to 1.5 bits per character, so a 20-character sentence gives only $2^{20}$ to $2^{30}$ guesses, and 171 to 256 characters of it are needed for 256 bits. The level of section 4 applies to random keys, and a key file reaches it directly.
- **Quantum.** Grover halves the entropy: $H$ bits of phrase entropy give about $2^{H/2}$ iterations, each a reversible Argon2 over 2 GiB of memory. That makes each iteration expensive; no published cost of it is known here. To reach $2^{128}$ quantum security from a phrase takes 256 bits of entropy: about 39 random printable characters, or 171 to 256 characters of English text. Any 256-bit key made from a phrase has the same limit. In this mode the phrase, not the 256-bit key, is the limit for every attacker.
- **Human factor.** The phrase is the only part of the system chosen by a person, and a memorable phrase follows the statistics of a language, which is what a guessing program exploits. Typing errors, reuse and disclosure are not addressed by any KDF. A random string from a password manager, or a key file, avoids this.
- **Side channels.** With Argon2i every address of the 2 GiB table is computed from public values (pass, lane, slice, position, the parameters) and never from the phrase, so observation of the cache during the KDF learns nothing about it; the `constant-time` tests check this with Valgrind for a secret phrase through Argon2i. Argon2id addresses its memory by data derived from the phrase from the second half of its first pass on, so on a shared machine observation of that access pattern can test phrase guesses offline; its first half is data-independent, and the trade-off attacks that pure data-independent addressing permits are blocked by the dependent half. This is the compromise [RFC 9106](#ref-rfc-9106) recommends. Before the KDF, with either variant, the phrase is brought into its canonical form without a branch, a memory address or a division that depends on its characters: every Unicode table is read from its first entry to its last for every character, a choice is made with a mask, and the order comes from a sort whose comparisons are fixed by the number of its elements ([Knuth](#ref-knuth-1998), algorithm 5.2.2M). A local observer can learn the length of the line that is typed, the length of its canonical form and that a phrase is refused; the characters stay hidden. The terminal and the keyboard driver are outside the program.
- **Resource check.** Before the 2 GiB are allocated, the program compares the requirement with `MemAvailable` from `/proc/meminfo` and with the address-space and data limits of the process (on macOS: the free, inactive and purgeable pages; on Windows: the free physical memory, the free commit limit and the memory limit of a job object), and stops with error 7 if either is too small; without this, Linux would overcommit the allocation and kill the process when the pages are touched. The check reads only public data and runs before any key material is derived **(tested)**.
- **Header limits.** The KDF bytes are read before the tag can be checked. When a file is read they must be one of the two sets that encryption writes; anything else is error 13 before the phrase is used ([src/keys.cpp](src/keys.cpp), `kdf_written`). A file therefore cannot make the phrase of whoever opens it go through a small table or fewer passes, where a guess is cheap. Changing the bytes changes the keys, so a modified header also fails authentication. A container made with a key file carries the bytes of Argon2id (`15 01 04 00`); nothing reads them, and the tag covers them.

## 10. ChaCha20

Sections 3 to 9 treat ChaCha20 as a generator without a shortcut. This section says what is known about the real cipher, how each known property meets the scheme, and what the scheme needs from it. The figures are those of the works named; how far each is checked against its work is said in section 10.2. What is said of the state in section 10.5 follows the text of [RFC 8439](#ref-rfc-8439) and of [Bernstein](#ref-bernstein-2008).

### 10.1 The cipher and this implementation

ChaCha is a family of stream ciphers of [Bernstein](#ref-bernstein-2008) (2008) with 8, 12 or 20 rounds. It is a variant of his Salsa20, changed to give more diffusion in every round with the same number of operations. ChaCha20 as [RFC 8439](#ref-rfc-8439) specifies it has a 256-bit key, a 32-bit block counter and a 96-bit nonce, and gives 64 bytes of keystream for every value of the counter; Bernstein's cipher has a counter and a nonce of 64 bits each in the same four words. The state is 16 words of 32 bits (section 10.5). A quarter round updates four words with four additions modulo $2^{32}$, four XORs and four rotations by 16, 12, 8 and 7 bits. It changes every one of its words twice and lets every word that goes in affect every word that comes out; with no carries, a change of one bit that goes in changes 12.5 bits that come out on average ([Bernstein](#ref-bernstein-2008), section 2.2). A round is four quarter rounds, 16 additions, 16 XORs and 16 rotations, on the columns of the state and on its diagonals in turn. After 20 rounds the input state is added to the result. There is no key schedule, no S-box and no table.

[src/chacha20.cpp](src/chacha20.cpp) is this cipher and nothing else: no round, constant or word order is changed, so the published analysis applies as it stands. Its portable code is the block function of RFC 8439 on one block. Where the CPU has the instructions and the build has the code for them ([src/chacha20_x86.cpp](src/chacha20_x86.cpp) with AVX2 on x86-64, [src/chacha20_arm.cpp](src/chacha20_arm.cpp) with NEON on arm64; the CMake option `GROOVYCHACHA_SIMD`), the vector code is used instead, chosen at run time. Both are checked against the quarter round, the block function and the encryption of RFC 8439 (sections 2.1.1, 2.3.2 and 2.4.2) and the vectors of its appendices A.1 and A.2, and against each other on random keys, nonces and counters **(tested)**.

### 10.2 What is known about ChaCha20

| Property or attack | Work | Data | Memory |
|---|---|---|---|
| Exhaustive key search | $2^{256}$ block functions | one known keystream block | one state of 64 bytes |
| Key recovery on 7 of the 20 rounds, differential-linear (the table below) | from $2^{248}$ down to $2^{142.08}$ | $2^{27}$ to $2^{128}$ keystream blocks of one key, at pairs of inputs with a chosen difference | below the table |
| Key recovery on 7.25 of the 20 rounds, differential-linear | down to $2^{212.43}$ | about $2^{101}$ of the same | below the table |
| Key recovery on 7.5 of the 20 rounds, differential-linear | from $2^{255.2}$ down to $2^{242.02}$ | $2^{32.6}$ to $2^{128}$ of the same | below the table |
| Distinguishers on 7 and 7.5 of the 20 rounds, differential-linear ([Li, Ding, Wang, Wan and Wang](#ref-li-2025-mixderive)) | $2^{162.28}$ and $2^{247.08}$; the abstract gives one figure for each | keystream blocks at pairs of inputs with a chosen difference | not in the abstract |
| Rotational analysis of the rounds as a permutation of 512 bits ([Barbero, Bellini and Makarim](#ref-barbero-2023)) | no attack on the cipher: in this respect the permutation does not behave as a random one for up to 17 rounds; for 17 rounds the authors put the probability of what they call a parallel rotational collision below $2^{-488}$, where a random permutation has $2^{-511}$ | inputs to the permutation in all 16 words | — |
| Related keys ([Barbero, Bazzanella and Bellini](#ref-barbero-2022)) | no attack: a rotational-XOR pair passes the first quarter round with probability about $2^{-251.8}$, above the $2^{-256}$ of a random permutation | keystream under keys in a relation that the analyst sets | — |
| Grover's algorithm ([Grover](#ref-grover-1996)) | about $2^{128}$ iterations | one known keystream block | a circuit for the block function |

The key recoveries, all on versions with fewer rounds and a 256-bit key:

| Rounds of 20 | Work | Data | Source |
|---|---|---|---|
| 7 | $2^{248}$ | $2^{27}$ | [Aumasson, Fischer, Khazaei, Meier and Rechberger](#ref-aumasson-2008), FSE 2008: the first attack, with probabilistic neutral bits |
| 7 | $2^{230.86}$ | $2^{48.83}$ | [Beierle, Leander and Todo](#ref-beierle-2020), CRYPTO 2020 |
| 7 | $2^{189.7}$ | $2^{102.63}$ | [Xu, Xu, Tan and Qi](#ref-xu-2024), ToSC 2024(2) |
| 7 | $2^{178.12}$ | $2^{101.09}$ | [Sharma, Dey, Sarkar and Maitra](#ref-sharma-2024), INDOCRYPT 2024 |
| 7 | $2^{148.2}$, or $2^{154.2}$ | $2^{127.7}$, or $2^{102.9}$ | [Flórez-Gutiérrez and Todo](#ref-florez-todo-2025a), EUROCRYPT 2025: bit puncturing in the place of probabilistic neutral bits |
| 7 | $2^{142.08}$, or $2^{152.3}$ | $2^{127.99}$, or $2^{100.91}$ | [Wang, Ding, Li, Wang, Wan and Hu](#ref-wang-2026), IEEE Internet of Things Journal 2026 |
| 7.25 | $2^{223.9}$ | $2^{100.8}$ | [Xu et al.](#ref-xu-2024) |
| 7.25 | $2^{212.43}$ | $2^{100.56}$ | [Sharma et al.](#ref-sharma-2024) |
| 7.5 | $2^{255.2}$ | $2^{32.6}$ | [Dey](#ref-dey-2024), IEEE Transactions on Information Theory 2024: the first attack on 7.5 rounds |
| 7.5 | $2^{253.23}$ | $2^{34.47}$ | [Sharma et al.](#ref-sharma-2024) |
| 7.5 | $2^{250.2}$ | $2^{127.1}$ | [Flórez-Gutiérrez and Todo](#ref-florez-todo-2025a), EUROCRYPT 2025 |
| 7.5 | $2^{243.6}$ | $2^{127.1}$ | [Flórez-Gutiérrez and Todo](#ref-florez-todo-2025b), ASIACRYPT 2025 |
| 7.5 | $2^{242.02}$, or $2^{245.76}$ | $2^{125.04}$, or $2^{127.99}$ | [Wang et al.](#ref-wang-2026) |

- **How they work.** They are differential-linear. The attacker has the key holder make keystream blocks under one key at pairs of inputs that differ by a chosen difference in the counter and nonce words, takes the input state from each whole keystream block, computes some rounds backwards under a guess of part of the key, and counts a bias ([Xu et al.](#ref-xu-2024), section 2.4). The data column is the number of keystream blocks of one key, and one key has $2^{128}$ inputs. A distinguisher counts a bias over such pairs without the guess of the key.
- **How far they reach.** No attack on more than 7.5 of the 20 rounds is known here, and no attack on the 20 rounds that costs less than the key search: $2^{256}$ block functions, or $2^{128}$ Grover iterations. The analysis is in progress: the figures for 7 rounds fell from $2^{248}$ to $2^{142}$ between 2008 and 2026, with the number of rounds at 7 to 7.5. [Aumasson](#ref-aumasson-2019) argues that ChaCha, like other primitives, does more rounds than its level needs.
- **Memory.** Table I of [Wang et al.](#ref-wang-2026) has a column for the memory and gives a figure for few attacks; of those listed here for one, $2^{217}$ for the attack of [Dey](#ref-dey-2024) on 7.5 rounds.
- **The claim of the designer.** [Bernstein](#ref-bernstein-2005-security) (section 2) states the security of Salsa20 as a conjecture: no machine tells the map from the input to the keystream block, under a uniform key, from a uniform random function at substantially less than the cost of a key search. A key search works with one query, and further queries are conjectured not to help. Of ChaCha he says that it follows the same design principles and speculates that it needs no more rounds than Salsa20 ([Bernstein](#ref-bernstein-2008), section 1.2). Neither statement is a proof.
- **Classes of keys.** No class of keys of the 20 rounds with special properties is known here. [Bernstein](#ref-bernstein-2005-security) (section 8) argues for Salsa20 that a class of keys that is easier to find, or of keys that act alike, would contradict the conjecture, and makes no claim about related keys.
- **The standard use.** ChaCha20 with Poly1305 is specified for IETF protocols in [RFC 8439](#ref-rfc-8439), an informational RFC of the Crypto Forum Research Group, and ChaCha is one of the ciphers of TLS, SSH, Noise and WireGuard ([Xu et al.](#ref-xu-2024), introduction). Its security as an authenticated cipher is reduced to the assumption that ChaCha20 is a PRF ([Procter](#ref-procter-2014)); [Degabriele, Govinden, Günther and Paterson](#ref-degabriele-2021) name a flaw in that analysis and prove a bound for many users, with the permutation of ChaCha20 taken as a random permutation (section 3.2). RFC 8439 limits one key and nonce to $2^{32}$ blocks, 256 GiB, which is the range of the counter.
- **Software side channels.** ChaCha20 uses additions, XORs and rotations by fixed amounts only: no table, and no branch or memory address that depends on the key or the data (section 8.3).
- **How the figures are checked.** [Xu et al.](#ref-xu-2024) is read in full; its Table 1 gives the figures of [Aumasson et al.](#ref-aumasson-2008) and of [Beierle et al.](#ref-beierle-2020), and its own. The figures of [Flórez-Gutiérrez and Todo](#ref-florez-todo-2025a) and of [Dey](#ref-dey-2024) are those of Table 1 of the former paper, in its version in the ePrint archive, read in that table and in what its sections 6 and 7 say of the data. The figures of [Wang et al.](#ref-wang-2026), of [Sharma et al.](#ref-sharma-2024) and of [Flórez-Gutiérrez and Todo](#ref-florez-todo-2025b) are those of Table I of Wang et al., in its version in the ePrint archive, which names the last of them as the attack of ASIACRYPT 2025 that its own improves by a factor of $2^{1.58}$. [Li et al.](#ref-li-2025-mixderive), [Barbero, Bellini and Makarim](#ref-barbero-2023), [Barbero, Bazzanella and Bellini](#ref-barbero-2022), [Aumasson](#ref-aumasson-2019) and [Procter](#ref-procter-2014) are known from their abstracts, and [Degabriele et al.](#ref-degabriele-2021) from its abstract and the slides of its talk at CCS 2021. [Bernstein, 2008](#ref-bernstein-2008) and RFC 8439 are read in full; of [Bernstein, 2005](#ref-bernstein-2005-security) the sections 2, 4 and 8, of [Bernstein, 2005](#ref-bernstein-2005-brute) the sections 2 and 4, of [Bernstein, 2011](#ref-bernstein-2011) the definition of HSalsa20 and Theorem 3.3, and of [Arciszewski](#ref-xchacha) section 2.2.

No attack on the 20 rounds is known that gains on a key search, and none on more than 7.5 of them. **Every attack in the tables works from keystream blocks of one key at two or more inputs, with a difference between the inputs that the attacker chose.**

### 10.3 How each property meets this scheme

| ChaCha20 property | In the deployed scheme |
|---|---|
| 256-bit key | every block has its own; a search for it costs $2^{256}$ and opens nothing else (section 7.1) |
| 20 rounds, 7.5 of them reached by key recoveries and distinguishers | they need pairs of whole keystream blocks of one key at a chosen input difference, $2^{27}$ to $2^{128}$ blocks for a key recovery; a key of the format makes half a block at one input (section 7.2) |
| Rotational properties of the rounds | concern the permutation with all 16 words free; the cipher sets four of them to its constants, and the format the other twelve to an output of a PRF, the block number and a random nonce (section 10.5) |
| Related keys | every ChaCha20 key is an independent output of a PRF; no two keys of the format stand in a relation that anyone knows or sets (section 10.5) |
| Search for many keys at once | needs keys that are used at one input; the test of every key of the format has an input of its own, apart from blocks of files that draw one nonce, about 2 at one input for $2^{64}$ files (sections 3.3 and 4) |
| 32-bit counter | the block number modulo $2^{32}$; it wraps after 128 GiB, under keys that differ (section 7.5) |
| 96-bit nonce | random for every file; it separates the keystreams of two files that share a salt (section 7.4) |
| 64 bytes of keystream per call | 32 are used; the other 32 never leave the program (section 10.5) |
| The final addition | of the eight words that are used, four have a public constant added and four a word of the key (section 10.5) |
| Grover on the key, $2^{128}$ | needs known keystream of the key; it gives the key of one block (section 7.1), or of two blocks behind a salt used twice (section 7.4) |
| No table lookups | nothing to guard against in software (section 8.3) |

### 10.4 What the scheme needs from ChaCha20

- **In the deployed scheme**, two things of $\mathrm{G}(T, j, \nu)$, the first 32 bytes of one keystream block under a uniform key at one public input:
    - *That they look uniform* (section 3). This is the PRF of the standard use ([Procter](#ref-procter-2014)), and the map of Bernstein's conjecture (section 10.2), asked once and with half of its answer left out. Leaving out half is a computation that anyone can do on a keystream block and that turns a uniform block into a uniform half, so whoever tells the half from uniform tells the block from uniform. [Bernstein](#ref-bernstein-2011) (Theorem 3.3) proves by this argument that HSalsa20, whose output is eight words of the state of Salsa20 after the rounds, is as hard to tell from uniform as Salsa20.
    - *That they do not give the key away*, which keeps the tweaks hidden (section 7.1). The first requirement does not include this one: a map that returns its key looks uniform at a uniform key (section 3). The standard assumption does include it. About one further key fits the half block of a key (section 7.1), so a key that someone computes from the half block is the right one about as often as not, and the right one gives the other half of the block. Whoever computes it at less than the cost of the search therefore tells a whole keystream block from a uniform one at that cost.
- **Behind a salt used twice**, ChaCha20 as a PRF of the nonce at two nonces under one key, which is its standard use, and its full strength against a key search: $2^{256}$ work, $2^{128}$ Grover iterations (section 7.4). There is no further layer. Behind a salt and a nonce used twice nothing that a cipher gives helps.
- **What ChaCha20 gives.** A key as long as $K$ and as one output of HMAC-SHA-256 (section 5), so that the one line of defence behind the tweak stands at the level of the scheme; a state with room for the key, the block number and a nonce at once (section 8.2); 12.5 rounds beyond the published attacks; code of additions, XORs and rotations, which keeps its timing independent of the key on a CPU without special instructions (section 8.3); and a specification with test vectors that the format uses as it stands.

### 10.5 The state and the final addition

[RFC 8439](#ref-rfc-8439) (section 2.3) fills the state of 16 words for every block. There is no key schedule: the eight words of the key are copied into the state as they are.

| Words | Hold | In the standard use | In this format | In the keystream block |
|---|---|---|---|---|
| 0 to 3 | the constants, the ASCII text `expand 32-byte k` | fixed | fixed | the state after the rounds plus a public value: **used**, bytes 0 to 15 of $z_i$ |
| 4 to 7 | the first half of the key | one key for the blocks of many messages | the first half of $T_i$, for one block | the state after the rounds plus a secret: **used**, bytes 16 to 31 of $z_i$ |
| 8 to 11 | the second half of the key | the same | the second half of $T_i$ | plus a secret: never leaves the program |
| 12 | the block counter | runs from block to block | the block number modulo $2^{32}$ | plus a public value: never leaves the program |
| 13 to 15 | the nonce | set by the sender, new for every message | random for every file | plus a public value: never leaves the program |

What is known to follow from this layout:

- **The rounds run backwards.** The 20 rounds transform the state invertibly, and the block is the sum of the result and the input state ([Bernstein](#ref-bernstein-2008), section 3.2). Without that sum a keystream block would be the state after the rounds, and the rounds run backwards from it to the input state, which holds the key. [Bernstein](#ref-bernstein-2011) says this of Salsa20, which is built the same way: the additions of the key words are critical for security, since the rounds are trivially invertible.
- **What a known block shows of the state after the rounds.** The words 0 to 3 exactly, since the constants are public; the words 4 to 7 up to the first half of the key; the words 8 to 15 not at all. Running the rounds backwards takes all 16 words.
- **Words of the state after the rounds serve as output elsewhere.** HChaCha20, the first step of XChaCha20, returns the words 0 to 3 and 12 to 15 of the state after the 20 rounds as a key of 256 bits, without the final addition ([Arciszewski](#ref-xchacha), section 2.2). Those are the words to which the addition adds a public value, so that anyone computes them from a keystream block; [Bernstein](#ref-bernstein-2011) builds the proof of XSalsa20 on that choice of words. The bytes 0 to 15 of $z_i$ are of that kind.
- **The constants.** The rounds apply the same quarter round to every column and to every diagonal, so a state whose columns are moved round gives a result whose columns are moved round; and apart from the carries the operations are compatible with a rotation of every word. [Bernstein](#ref-bernstein-2005-security) (section 4) describes a shift structure and a rotation structure of this kind in Salsa20 and gives the constants as what removes them: four fixed words that differ from each other, from their rotations and from each other's rotations, so that no two states of the cipher are a shift or a rotation of each other, and the attacker controls less of the state. ChaCha keeps these constants and puts them in its first row ([Bernstein](#ref-bernstein-2008), section 3.2). The rotational analysis of section 10.2 is of the rounds with all 16 words free.
- **The inputs.** Counter and nonce are the 128 bits that an attacker of the standard use controls, and ChaCha keeps them together in the last row ([Bernstein](#ref-bernstein-2008), section 3.2). The published attacks put their differences there (section 10.2). In this format nobody sets them, and no key meets two of them.
- **Related keys.** With no key schedule, a difference between two keys enters the state as a difference between two inputs does. [Bernstein](#ref-bernstein-2005-security) (section 8) makes no claim for keys in a known relation, on the ground that the standard protocols give an attacker none. The keys of this format are independent outputs of a PRF, so none of them stands in a relation that an attacker knows.
- **The counter.** With 32 bits it limits one key and nonce to $2^{32}$ blocks ([RFC 8439](#ref-rfc-8439)). The format uses one value of it for every key (section 7.5).

## 11. Summary of the attacks: work, data and memory

The level of the scheme with a key file is the first row. **Every row below it that costs less work needs data that the format does not make**: two or more keystream blocks of one ChaCha20 key at chosen inputs, $2^{128}$ blocks of one file, $2^{128}$ tags under one MAC key, two files with one salt, many keys at one input, or a superposition oracle.

| Attack | Work | Data | Memory | Section |
|---|---|---|---|---|
| Search for $K$, key file | $2^{256}$ guesses of 9 SHA-256 compressions | one file | a few hundred bytes | 4, 5.6 |
| The same with Grover (Q1) | $2^{128}$ iterations | one file | a circuit for HMAC-SHA-256 | 4 |
| Search for a phrase | (guesses of the phrase) $\times$ ($6\cdot 2^{21}$ or $2^{21}$ Argon2 block compressions) | one file | **2 GiB for every guess in parallel** | 9 |
| Search for the tweak key of a file | $2^{256}$ guesses of 4 SHA-256 compressions and one ChaCha20 block function; $2^{128}$ Grover iterations | one known block; it opens that file | negligible | 4, 7.1 |
| Search for one of the tweak keys of $N$ files | $2^{256}$ block functions, and $2^{256}\cdot 4/N$ compressions in format 1.0.0 or $2^{256}\cdot(2 + 2/N)$ in format 1.2.0 | one known block of each file | negligible | 4 |
| Search for the ChaCha20 key of one block | $2^{256}$ block functions; $2^{128}$ Grover iterations | the plaintext of that block; it opens no other block | negligible | 7.1 |
| Guessing a tag | $2^{256}$ tries, with a quantum computer as well | every try judged by the key holder's program | none | 4, 6 |
| Generic forgeries and state recovery on HMAC-SHA-256 | $2^{128}$ to $2^{192}$ | **about $2^{128}$ tags under one MAC key**, on chosen messages; the format gives one tag per MAC key, on a message nobody chooses | up to the data, $2^{133}$ bytes | 6 |
| Differential-linear key recovery on ChaCha, 7 to 7.5 of the 20 rounds | $2^{142}$ to $2^{255}$ | **$2^{27}$ to $2^{128}$ whole keystream blocks of one key at chosen pairs of inputs; the format gives half a block per key, at one input** | a figure for few of them; $2^{217}$ for one on 7.5 rounds | 7.2, 10.2 |
| Differential-linear distinguishers on ChaCha, 7 and 7.5 of the 20 rounds | $2^{162}$ and $2^{247}$ | **keystream blocks of one key at chosen pairs of inputs; the format gives half a block per key, at one input** | — | 7.2, 10.2 |
| Search for one of $N$ keys at once | the search for one key, divided by $N$ | **$N$ keys used at one input; the test of every key of the format has an input of its own, apart from blocks of files that draw one nonce, about 2 for $2^{64}$ files** | — | 3.3, 4 |
| Equal tweaks within a file | a sort | **about $2^{128}$ blocks of one file, $2^{133}$ bytes**; even then the counters differ | the blocks | 7.5 |
| A salt used twice: ChaCha20 under one key and two nonces | $2^{256}$; $2^{128}$ Grover iterations, for every block apart | **two files of one key file with the same 128-bit salt: an even chance near $2^{64}$ files** | negligible | 7.4 |
| A salt and a nonce used twice: the same keystream | one XOR | **two files of one key file with the same salt and nonce: $2^{-224}$ per pair** | none | 7.4 |
| Period finding (Q2) | — | **a keyed function with a secret XORed onto a chosen input; the format has none** | — | 7.6 |
| HMAC under superposition queries (Q2) | — | **about $2^{85}$ quantum queries to the keyed function** | quantum memory | 6 |

## 12. What is not covered

- **No review, and proofs from assumptions or from a model only.** Section 3.1 reduces the confidentiality and the integrity of a file, with a key file, to the PRF assumption and the assumption on the generator; section 3.2 reduces them, for each format, to HMAC-SHA-256 as a PRF for many keys at once, with the permutation of ChaCha20 taken as a random permutation; section 3.3 bounds them for the files of format 1.2.0 of any number of key files in a model that takes HMAC-SHA-256 for a keyed random function as well, which neither function is, against an attacker without a quantum computer. Nobody else has checked the derivations. The reductions do not say what an attack on HMAC-SHA-256 or on the generator costs: those figures are cost models and heuristic arguments. The bound of section 3.1 loses a factor of the number of keys, so it proves a lower level than the count of section 4 gives; the bound of section 3.2 loses no such factor and reaches 1 at a work of about $2^{254}$ for format 1.2.0 and about $2^{250}$ for format 1.0.0, with a permutation of ChaCha20 that the model takes as random (section 3.2); that of section 3.3 reaches 1 at about $2^{256}$ evaluations up to $2^{44}$ files in all and $2^{254.9}$ for $2^{64}$, for any number of key files. A phrase and superposition queries are outside all three, more than one key file is outside the first two, and files of format 1.0.0 made are outside the third. A standard construction such as ChaCha20-Poly1305 or AES-256-GCM gives a reviewed level.
- **The PRF assumption.** The scheme rests on HMAC-SHA-256 under a 32-byte key being a pseudorandom function. Section 6 lists what is known against it.
- **ChaCha20.** The scheme rests on 20 rounds of ChaCha giving 256 bits that cannot be told from uniform for a uniform key. Section 10 says what is published; this document adds no cryptanalysis of ChaCha20 to it, and the literature on reduced rounds is still moving. That the key cannot be computed from half a keystream block is an assumption as well (section 10.4).
- **Other implementations.** The format enforces a fresh salt and nonce; a fault in another implementation of the format that reused both would leave two texts under one keystream, as a key and a nonce used twice do in any use of ChaCha20 (section 7.3).
- **Integrity rests on the tag alone.** The cipher does not diffuse, so a changed ciphertext that passed the tag would be a changed plaintext of the attacker's choice where he knows the plaintext (section 7.3).
- **Superposition queries.** What section 7.6 says about them is an argument about the shape of the scheme, not a proof.
- **Side channels of the hardware.** The constant-time tests cover branches, memory addresses and timing differences that they can resolve, with the compilers and on the machines that run them. They do not cover power or electromagnetic measurements (section 6) or effects below the noise.
- **A host that reads memory.** Root, a debugger with the rights for it and hibernation can read what the program holds (section 8).
- **The phrase.** In phrase mode the limit is the entropy of the phrase and the person who chooses it (section 9). The quantum cost of a reversible Argon2 is not costed here.
- **Quantum memory.** Where an attack would need a quantum memory addressed by a quantum state, its cost is not stated (section 2.1).
- **More than about $2^{64}$ files under one key file.** Beyond that a repeated salt is expected (section 7.4). The bounds of sections 3.1 and 3.2 leave such runs out; that of section 3.3 counts them, for format 1.2.0 in its model, up to about $2^{112}$ files, where a salt and a nonce used twice are to be expected. No realistic use comes near it.
- **Files of more than $2^{32}$ blocks.** The counter wraps there (section 7.5); the program accepts such a file.

## 13. Where the figures come from

**Derived.** The levels $2^{256}$ and $2^{128}$, the data figures $2^{128}$ blocks and $2^{128}$ tags, the probabilities of a repeated salt, of a repeated salt and nonce and of equal tags, the $2^{45.2}$ blocks a year, the numbers in the bounds of sections 3.1 to 3.3, the values of the factors $\eta$ and $\delta$ of section 3.3 and the numbers of files at which the terms reach 1, the 9 compressions of a guess and what a guess shares between many targets follow from the sizes of the format, the code and the measured speed, by the arguments of the sections named. [tools/bound_figures.py](tools/bound_figures.py) recomputes the figures of the bounds, and [tools/toy_format.py](tools/toy_format.py) runs the format of section 3.3 at toy sizes (section 14.3). The figures for the attacks on HMAC are those of the papers cited, with $l = n = 256$ for HMAC-SHA-256, and so is the limit of about $2^{126}$ evaluations of the compression function on the model of section 3.3. The figures for the attacks on reduced-round ChaCha are those of the papers cited in section 10.2, which says for each how it is checked.

**Counted from the code.** The compressions of SHA-256 and the ChaCha20 calls of a file follow from [src/keys.cpp](src/keys.cpp), [src/groovychacha_cipher.cpp](src/groovychacha_cipher.cpp), [src/container.cpp](src/container.cpp) and [src/sha256.cpp](src/sha256.cpp). A file of $n$ blocks takes, to encrypt or to decrypt, $n$ ChaCha20 block functions and

$$13 + 2n + \lceil (45 + 32n)/64\rceil$$

compressions of SHA-256: 8 for the keys, 2 for the key pads of the tweak key, 2 for the tweak of each block, and for the tag 2 for its key pads, one for the outer hash and $\lceil (45 + 32n)/64\rceil$ for header and ciphertext. The count is the same in both formats. That is 17 for the smallest file and 27 for the 5 blocks of [test/format-1.2.0/hello.bin](test/format-1.2.0/hello.bin) or [test/format-1.0.0/hello.bin](test/format-1.0.0/hello.bin). A guess of $K$ takes 9 of the 17 (section 5.6).

**Tested.** The statements marked **(tested)** are checked by the tests of the suite, built and run locally with `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` on Linux x86-64, with the preset `arm64` for Linux arm64, cross-built and run under QEMU user mode or built on an arm64 machine, and with the preset `s390x` for the byte order of both formats on a big-endian CPU (`tools/check_local.sh` runs all of them). The workflow `build.yml` runs them natively on GitHub's Linux, macOS and Windows runners for x86-64 and arm64 on every push of code to a branch, and the release workflow runs them again on the release binaries: static Linux binaries on `ubuntu-22.04` and `ubuntu-22.04-arm`, the universal macOS binary on `macos-26` (and its files on `macos-15-intel`), Windows binaries built with MSVC on `windows-2025-vs2026` and `windows-11-arm`. A test fails when its statement does not hold. [TESTING.md](TESTING.md) describes the tests.

| Check | Test |
|---|---|
| SHA-256 against FIPS 180-4 (the empty message, "abc", two blocks, one million times "a"); HMAC-SHA-256 against RFC 4231, test cases 2 and 6 | `primitives` |
| ChaCha20, both implementations, against RFC 8439: the quarter round (2.1.1), the block function (2.3.2 and the five vectors of A.1), the encryption (2.4.2 and the three vectors of A.2); the portable code against the vector code on 1000 random cases, counters that run over $2^{32}$ among them; a changed key bit changes 192 to 320 of the 512 bits of a keystream block | `primitives`; without vector code in the build or the CPU the comparison is skipped, and the test says so |
| The keys of each format, the tweaks of blocks 0 and 259, ten blocks, and six blocks from block $2^{32}-3$ on, with fixed key bytes, salt and nonce, against stored answers | `primitives`; the answers of both formats come from one implementation of both that shares no code with the program (Python's `hmac` and `hashlib` and the ChaCha20 of the `cryptography` library, and OpenSSL for Argon2), which is not in the repository; it opens the fixtures of both formats |
| A phrase gives the keys of a key file whose bytes are the output of Argon2 | `primitives` |
| BLAKE2b, Argon2i and Argon2id against RFC 9106 and the reference implementation; CRC-32 | `primitives` |
| Equal blocks, tweaks, bits of the tweak key, of the nonce and of the salt, and the two formats apart (section 8.2); a fresh salt, nonce and first block for every container | `primitives` |
| Containers cut short, with a changed byte, another magic, the magic or the tag lines of the other format, another key, KDF bytes that encryption does not write | `primitives`, `e2e`: error 13 |
| The files of [test/format-1.0.0/](test/format-1.0.0/) and of [test/format-1.2.0/](test/format-1.2.0/): binary with the key file, e-mail form with an ASCII phrase, with a phrase outside ASCII, and with a phrase through Argon2id | `e2e`: they decrypt |
| The residue scan (section 8) | `e2e` |
| Error 7 for too little memory | `e2e`, native builds |
| No secret-dependent branch or address; no branch in `hex_digit`, no division in the canonical form of a phrase; timing | `ct_valgrind`, `ct_valgrind_detects_a_leak`, `ct_branches`, and with `GROOVYCHACHA_TIMING_TESTS=ON` `ct_timing` |
| The Unicode tables of the canonical form, pinned by a SHA-256 over them | `primitives`, `unicode_check` |
| Files of both formats made by the x86-64 build and by the arm64 build open in both | `test_e2e --interop-make` and `--interop-check` |

**Measured.** The times come from one core of an Intel Core Ultra 7 265 (x86-64, AVX2) under Linux, program 1.0.0, the build of the `ci` preset, whose ChaCha20 is the AVX2 code, the best of three runs, with a key file unless said otherwise.

| What | Figure |
|---|---|
| 1 MiB | 0.036 s to encrypt, 0.038 s to decrypt |
| 16 MiB | 0.41 s to encrypt, 0.40 s to decrypt: about 41 MB/s |
| The same with the portable ChaCha20 code (`-DGROOVYCHACHA_SIMD=OFF`) | 1 MiB 0.034 s each way; 16 MiB 0.38 s to encrypt, 0.37 s to decrypt: about 45 MB/s |
| ChaCha20 keystream alone, into memory (the info line of `test_primitives`) | 667 MB/s with the portable code and 3011 MB/s with AVX2 on an idle machine; 553 and 2482 MB/s while the local check runs |
| 1 MiB with a phrase through Argon2i (2 GiB, 6 passes, 4 lanes), the default | 7.69 s in all |
| 1 MiB with a phrase through Argon2id (2 GiB, 1 pass, 4 lanes) | 1.88 s in all |
| Peak memory of a run with a phrase | 2,102,452 KiB, 2.0 GiB |
| `tools/check_local.sh`, all 19 builds | 529 s; the times of the builds add up to 3198 s, `arm64-static` under QEMU takes 515 s of them and the timing test 14 s |
| The smallest file | 100 bytes: 36 of header, 32 of one block, 32 of tag |
| 16 MiB in each format, with the program that writes both, built and measured the same way | format 1.2.0: 0.40 s to encrypt, 0.39 s to decrypt; format 1.0.0: 0.41 s and 0.40 s. With the portable ChaCha20 code: 0.37 s and 0.36 s, and 0.39 s and 0.38 s. The two formats run at the same speed |

One HMAC-SHA-256 call for every 32-byte block, two SHA-256 compressions, sets the speed of the program, which is why the vector code of ChaCha20 does not make the program faster. The $2^{45.2}$ blocks a year of section 2.1 are 41 MB/s in blocks of 32 bytes.

## 14. References

The works that this document cites, with the sections that cite them. How far a statement taken from a work is checked against it is said in the section that cites it. The entries for the works on ChaCha20 are those of bibliographic records (Crossref), of the IACR ePrint archive, of the RFC Editor, of the IETF Datatracker for the Internet-Draft, of the author's pages for Bernstein and of Govinden's page for the slides of Degabriele et al., looked up for this document. The entries for the other works are those of bibliographic records (Crossref, the publisher's page for Li, Liu, Wang, Dong and Sun), of the IACR ePrint archive and of the RFC Editor.

### 14.1 Papers and books

- <a id="ref-anand-2016"></a>Anand, Targhi, Tabia and Unruh. *Post-Quantum Security of the CBC, CFB, OFB, CTR, and XTS Modes of Operation.* PQCrypto 2016, pp. 44-63. [doi:10.1007/978-3-319-29360-8_4](https://doi.org/10.1007/978-3-319-29360-8_4). Section 7.6.
- <a id="ref-aumasson-2019"></a>Aumasson. *Too Much Crypto.* IACR ePrint 2019/1492. Section 10.2.
- <a id="ref-aumasson-2008"></a>Aumasson, Fischer, Khazaei, Meier and Rechberger. *New Features of Latin Dances: Analysis of Salsa, ChaCha, and Rumba.* Fast Software Encryption 2008, pp. 470-488. [doi:10.1007/978-3-540-71039-4_30](https://doi.org/10.1007/978-3-540-71039-4_30). ePrint 2007/472. Section 10.2.
- <a id="ref-barbero-2022"></a>Barbero, Bazzanella and Bellini. *Rotational Cryptanalysis on ChaCha Stream Cipher.* Symmetry 14(6), 2022, article 1087. [doi:10.3390/sym14061087](https://doi.org/10.3390/sym14061087). Section 10.2.
- <a id="ref-barbero-2023"></a>Barbero, Bellini and Makarim. *Rotational analysis of ChaCha permutation.* Advances in Mathematics of Communications 17(6), 2023, pp. 1422-1439. [doi:10.3934/amc.2021057](https://doi.org/10.3934/amc.2021057). ePrint 2020/1049. Section 10.2.
- <a id="ref-beierle-2020"></a>Beierle, Leander and Todo. *Improved Differential-Linear Attacks with Applications to ARX Ciphers.* CRYPTO 2020, pp. 329-358. [doi:10.1007/978-3-030-56877-1_12](https://doi.org/10.1007/978-3-030-56877-1_12). ePrint 2020/775. Section 10.2.
- <a id="ref-bellare-2006"></a>Bellare. *New Proofs for NMAC and HMAC: Security Without Collision-Resistance.* CRYPTO 2006, pp. 602-619. [doi:10.1007/11818175_36](https://doi.org/10.1007/11818175_36). ePrint 2006/043. Section 6.
- <a id="ref-bellare-namprempre-2000"></a>Bellare and Namprempre. *Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm.* ASIACRYPT 2000, pp. 531-545. [doi:10.1007/3-540-44448-3_41](https://doi.org/10.1007/3-540-44448-3_41). Section 3.1.
- <a id="ref-bernstein-2008"></a>Bernstein. *ChaCha, a variant of Salsa20.* 2008-01-28, document ID 4027b5256e17b9796842e6d0f68b0b5e. [cr.yp.to/chacha/chacha-20080128.pdf](https://cr.yp.to/chacha/chacha-20080128.pdf). Section 10.
- <a id="ref-bernstein-2011"></a>Bernstein. *Extending the Salsa20 nonce.* 2011-02-04, document ID c4b172305ff16e1429a48d9434d50e8a. [cr.yp.to/snuffle/xsalsa-20110204.pdf](https://cr.yp.to/snuffle/xsalsa-20110204.pdf). Sections 10.2, 10.4 and 10.5.
- <a id="ref-bernstein-2005-security"></a>Bernstein. *Salsa20 security.* 2005-04-27. [cr.yp.to/snuffle/security.pdf](https://cr.yp.to/snuffle/security.pdf). Sections 10.2 and 10.5.
- <a id="ref-bernstein-2005-brute"></a>Bernstein. *Understanding brute force.* 2005-04-25, document ID 73e92f5b71793b498288efe81fe55dee. [cr.yp.to/snuffle/bruteforce-20050425.pdf](https://cr.yp.to/snuffle/bruteforce-20050425.pdf). Sections 4 and 10.2.
- <a id="ref-degabriele-2021"></a>Degabriele, Govinden, Günther and Paterson. *The Security of ChaCha20-Poly1305 in the Multi-User Setting.* ACM CCS 2021, pp. 1981-2003. [doi:10.1145/3460120.3484814](https://doi.org/10.1145/3460120.3484814). ePrint 2023/085. The slides of the talk at CCS 2021: [jeromegovinden.com/files/CCS2021-Long-Talk-Slides.pdf](https://jeromegovinden.com/files/CCS2021-Long-Talk-Slides.pdf). Sections 3.2, 3.3 and 10.2.
- <a id="ref-dey-2024"></a>Dey. *Advancing the Idea of Probabilistic Neutral Bits: First Key Recovery Attack on 7.5 Round ChaCha.* IEEE Transactions on Information Theory 70(8), 2024, pp. 6091-6106. [doi:10.1109/TIT.2024.3389874](https://doi.org/10.1109/TIT.2024.3389874). Section 10.2.
- <a id="ref-dinur-leurent-2014"></a>Dinur and Leurent. *Improved Generic Attacks against Hash-Based MACs and HAIFA.* CRYPTO 2014, pp. 149-168. [doi:10.1007/978-3-662-44371-2_9](https://doi.org/10.1007/978-3-662-44371-2_9). ePrint 2014/441. Section 6.
- <a id="ref-dodis-2012"></a>Dodis, Ristenpart, Steinberger and Tessaro. *To Hash or Not to Hash Again? (In)Differentiability Results for $H^2$ and HMAC.* CRYPTO 2012, pp. 348-366. [doi:10.1007/978-3-642-32009-5_21](https://doi.org/10.1007/978-3-642-32009-5_21). ePrint 2013/382. Section 3.3.
- <a id="ref-florez-todo-2025b"></a>Flórez-Gutiérrez and Todo. *Divide-and-Conquer Trail Enumeration Puncturing: Application to Salsa and ChaCha.* ASIACRYPT 2025, pp. 35-65. [doi:10.1007/978-981-95-5018-0_2](https://doi.org/10.1007/978-981-95-5018-0_2). Section 10.2.
- <a id="ref-florez-todo-2025a"></a>Flórez-Gutiérrez and Todo. *Improved Cryptanalysis of ChaCha: Beating PNBs with Bit Puncturing.* EUROCRYPT 2025, pp. 427-457. [doi:10.1007/978-3-031-91107-1_15](https://doi.org/10.1007/978-3-031-91107-1_15). ePrint 2025/437. Section 10.2.
- <a id="ref-gazi-pietrzak-rybar-2014"></a>Gaži, Pietrzak and Rybár. *The Exact PRF-Security of NMAC and HMAC.* CRYPTO 2014, pp. 113-130. [doi:10.1007/978-3-662-44371-2_7](https://doi.org/10.1007/978-3-662-44371-2_7). ePrint 2014/578. Section 6.
- <a id="ref-grover-1996"></a>Grover. *A fast quantum mechanical algorithm for database search.* STOC '96, pp. 212-219. [doi:10.1145/237814.237866](https://doi.org/10.1145/237814.237866). Sections 2 and 10.2.
- <a id="ref-guo-2014"></a>Guo, Peyrin, Sasaki and Wang. *Updates on Generic Attacks against HMAC and NMAC.* CRYPTO 2014, pp. 131-148. [doi:10.1007/978-3-662-44371-2_8](https://doi.org/10.1007/978-3-662-44371-2_8). Section 6.
- <a id="ref-hosoyamada-iwata-2021"></a>Hosoyamada and Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model.* CRYPTO 2021, pp. 585-615. [doi:10.1007/978-3-030-84242-0_21](https://doi.org/10.1007/978-3-030-84242-0_21). ePrint 2021/774. Section 6.
- <a id="ref-hosoyamada-sasaki-2021"></a>Hosoyamada and Sasaki. *Quantum Collision Attacks on Reduced SHA-256 and SHA-512.* CRYPTO 2021, pp. 616-646. [doi:10.1007/978-3-030-84242-0_22](https://doi.org/10.1007/978-3-030-84242-0_22). ePrint 2021/292. Section 6.
- <a id="ref-jaques-rattew-2025"></a>Jaques and Rattew. *QRAM: A Survey and Critique.* Quantum 9, 2025, article 1922. [doi:10.22331/q-2025-12-02-1922](https://doi.org/10.22331/q-2025-12-02-1922). arXiv:2305.10310. Section 2.1.
- <a id="ref-jaques-schanck-2019"></a>Jaques and Schanck. *Quantum Cryptanalysis in the RAM Model: Claw-Finding Attacks on SIKE.* CRYPTO 2019, pp. 32-61. [doi:10.1007/978-3-030-26948-7_2](https://doi.org/10.1007/978-3-030-26948-7_2). ePrint 2019/103. Section 2.1.
- <a id="ref-kaplan-2016-period"></a>Kaplan, Leurent, Leverrier and Naya-Plasencia. *Breaking Symmetric Cryptosystems Using Quantum Period Finding.* CRYPTO 2016, pp. 207-237. [doi:10.1007/978-3-662-53008-5_8](https://doi.org/10.1007/978-3-662-53008-5_8). Section 7.6.
- <a id="ref-kaplan-2016-linear"></a>Kaplan, Leurent, Leverrier and Naya-Plasencia. *Quantum Differential and Linear Cryptanalysis.* IACR Transactions on Symmetric Cryptology 2016(1), pp. 71-94. [doi:10.46586/tosc.v2016.i1.71-94](https://doi.org/10.46586/tosc.v2016.i1.71-94). Section 2.1.
- <a id="ref-khovratovich-2012"></a>Khovratovich, Rechberger and Savelieva. *Bicliques for Preimages: Attacks on Skein-512 and the SHA-2 Family.* Fast Software Encryption 2012, pp. 244-263. [doi:10.1007/978-3-642-34047-5_15](https://doi.org/10.1007/978-3-642-34047-5_15). Section 6.
- <a id="ref-knuth-1998"></a>Knuth. *The Art of Computer Programming, Volume 3: Sorting and Searching.* Second edition, Addison-Wesley 1998. Algorithm 5.2.2M (merge exchange). Section 9.
- <a id="ref-lecomte-2026"></a>Lecomte, Maillard, Moran, Renault and Smith. *Soft Analytical Side-Channel Attacks on SHA-2 and HMAC.* IACR Transactions on Cryptographic Hardware and Embedded Systems 2026(3), pp. 1205-1227. [doi:10.46586/tches.v2026.i3.1205-1227](https://doi.org/10.46586/tches.v2026.i3.1205-1227). ePrint 2026/2071. Section 6.
- <a id="ref-leurent-peyrin-wang-2013"></a>Leurent, Peyrin and Wang. *New Generic Attacks against Hash-Based MACs.* ASIACRYPT 2013, pp. 1-20. [doi:10.1007/978-3-642-42045-0_1](https://doi.org/10.1007/978-3-642-42045-0_1). ePrint 2014/406. Section 6.
- <a id="ref-li-2025-mixderive"></a>Li, Ding, Wang, Wan and Wang. *Mixderive: A New Framework of Deriving Linear Approximations and Improved Differential-Linear Distinguishers for ChaCha.* ISPEC 2025, pp. 127-144. [doi:10.1007/978-981-95-9284-5_8](https://doi.org/10.1007/978-981-95-9284-5_8). ePrint 2025/1670, which names the first four authors. Section 10.2.
- <a id="ref-li-liu-wang-2024"></a>Li, Liu and Wang. *New Records in Collision Attacks on SHA-2.* EUROCRYPT 2024, pp. 158-186. [doi:10.1007/978-3-031-58716-0_6](https://doi.org/10.1007/978-3-031-58716-0_6). ePrint 2024/349. Section 6.
- <a id="ref-li-2024-31"></a>Li, Liu, Wang, Dong and Sun. *The First Practical Collision for 31-Step SHA-256.* ASIACRYPT 2024. [doi:10.1007/978-981-96-0941-3_8](https://doi.org/10.1007/978-981-96-0941-3_8). Section 6.
- <a id="ref-maurer-2004"></a>Maurer, Renner and Holenstein. *Indifferentiability, Impossibility Results on Reductions, and Applications to the Random Oracle Methodology.* TCC 2004, pp. 21-39. [doi:10.1007/978-3-540-24638-1_2](https://doi.org/10.1007/978-3-540-24638-1_2). ePrint 2003/161. Section 3.3.
- <a id="ref-peyrin-sasaki-wang-2012"></a>Peyrin, Sasaki and Wang. *Generic Related-Key Attacks for HMAC.* ASIACRYPT 2012, pp. 580-597. [doi:10.1007/978-3-642-34961-4_35](https://doi.org/10.1007/978-3-642-34961-4_35). ePrint 2012/684. Section 6.
- <a id="ref-preneel-van-oorschot-1995"></a>Preneel and van Oorschot. *MDx-MAC and Building Fast MACs from Hash Functions.* CRYPTO '95, pp. 1-14. [doi:10.1007/3-540-44750-4_1](https://doi.org/10.1007/3-540-44750-4_1). Sections 5.4 and 6.
- <a id="ref-procter-2014"></a>Procter. *A Security Analysis of the Composition of ChaCha20 and Poly1305.* IACR ePrint 2014/613. Sections 3, 10.2 and 10.4.
- <a id="ref-ristenpart-2011"></a>Ristenpart, Shacham and Shrimpton. *Careful with Composition: Limitations of the Indifferentiability Framework.* EUROCRYPT 2011, pp. 487-506. [doi:10.1007/978-3-642-20465-4_27](https://doi.org/10.1007/978-3-642-20465-4_27). ePrint 2011/339. Section 3.3.
- <a id="ref-sharma-2024"></a>Sharma, Dey, Sarkar and Maitra. *On Improved Cryptanalytic Results Against ChaCha for Reduced Rounds ≥ 7.* INDOCRYPT 2024, pp. 29-52. [doi:10.1007/978-3-031-80311-6_2](https://doi.org/10.1007/978-3-031-80311-6_2). Section 10.2.
- <a id="ref-shor-1997"></a>Shor. *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer.* SIAM Journal on Computing 26(5), 1997, pp. 1484-1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Section 2.
- <a id="ref-simon-1997"></a>Simon. *On the Power of Quantum Computation.* SIAM Journal on Computing 26(5), 1997, pp. 1474-1483. [doi:10.1137/S0097539796298637](https://doi.org/10.1137/S0097539796298637). Sections 2 and 7.6.
- <a id="ref-song-yun-2017"></a>Song and Yun. *Quantum Security of NMAC and Related Constructions.* CRYPTO 2017, pp. 283-309. [doi:10.1007/978-3-319-63715-0_10](https://doi.org/10.1007/978-3-319-63715-0_10). Section 6.
- <a id="ref-wang-2026"></a>Wang, Ding, Li, Wang, Wan and Hu. *Enhanced Differential-Linear Cryptanalysis of ChaCha Based on Bit Puncturing.* IEEE Internet of Things Journal 13(16), 2026, pp. 38091-38103. [doi:10.1109/JIOT.2026.3704689](https://doi.org/10.1109/JIOT.2026.3704689). ePrint 2026/1837. Section 10.2.
- <a id="ref-xu-2024"></a>Xu, Xu, Tan and Qi. *Differential-Linear Cryptanalysis of Reduced Round ChaCha.* IACR Transactions on Symmetric Cryptology 2024(2), pp. 166-189. [doi:10.46586/tosc.v2024.i2.166-189](https://doi.org/10.46586/tosc.v2024.i2.166-189). Sections 7.2 and 10.2.

### 14.2 Standards and specifications

- <a id="ref-xchacha"></a>draft-irtf-cfrg-xchacha-03. Arciszewski. *XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305.* Internet-Draft of the Crypto Forum Research Group, 2020; not an RFC. [datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/03/](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/03/). Sections 10.2 and 10.5.
- <a id="ref-fips-180-4"></a>FIPS PUB 180-4. *Secure Hash Standard (SHS).* National Institute of Standards and Technology, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). SHA-256. Sections 1, 5.6 and 6.
- <a id="ref-nist-pqc"></a>NIST. *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process.* 2016. The security categories. Sections 4 and 5.2.
- <a id="ref-rfc-2104"></a>RFC 2104. Krawczyk, Bellare and Canetti. *HMAC: Keyed-Hashing for Message Authentication.* 1997. Sections 1, 5.3 and 5.6.
- <a id="ref-rfc-4231"></a>RFC 4231. Nystrom. *Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512.* 2005. Sections 5.5, 5.6 and 6.
- <a id="ref-rfc-8439"></a>RFC 8439. Nir and Langley. *ChaCha20 and Poly1305 for IETF Protocols.* 2018. Sections 1, 3, 7.1 and 10.
- <a id="ref-rfc-9106"></a>RFC 9106. Biryukov, Dinu, Khovratovich and Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.* 2021. Section 9.
- <a id="ref-unicode"></a>The Unicode Standard, Version 18.0.0, with Unicode Standard Annex #15, *Unicode Normalization Forms.* The Unicode Consortium. Section 9.

### 14.3 Statements without a named source

- <a id="ref-welch"></a>**Welch's t-test** (section 8.3). The statistic is that of Welch, *The Generalization of 'Student's' Problem when Several Different Population Variances are Involved*, Biometrika 34(1-2), 1947, pp. 28-35, [doi:10.1093/biomet/34.1-2.28](https://doi.org/10.1093/biomet/34.1-2.28). The timing test ([test/ct_timing.cpp](test/ct_timing.cpp)) follows the method of dudect: Reparaz, Balasch and Verbauwhede, *Dude, is my code constant time?*, DATE 2017, pp. 1697-1702, [doi:10.23919/DATE.2017.7927267](https://doi.org/10.23919/DATE.2017.7927267). Both are known here by their bibliographic records. The limit of $|t| = 10$ is the one set in the test program.
- **The fraction $1 - 1/e$** (section 7.1) is the fraction of the values that a random function from a set to itself takes; that the first 256 bits of a ChaCha20 keystream block, as a function of the key, behave so is an assumption, not a result of a paper.
- **One block function call, one block** (sections 4, 7.1 and 7.5). That keys used at inputs that do not overlap cannot be searched together is [Bernstein](#ref-bernstein-2005-brute)'s. That a guess of a key of this format is tested by one call against the blocks that share its nonce and counter, and against no others, and what a guess of $K$ or of a tweak key shares between files, are counts over the inputs of the block function and of HMAC and not results of a paper.
- **The columns of the state moved round** (section 10.5). That the 20 rounds of ChaCha give the result with its columns moved round for a state with its columns moved round follows from the list of the quarter rounds in RFC 8439, section 2.3, and is not a result of a paper; Bernstein's statement is of the diagonal of Salsa20.
- **The reductions** (sections 3.1 and 3.2). The bounds of both formats and their derivations are an argument of this document and not a result of a paper. Their steps are of common kinds: a keyed function replaced by a random function, the keys of one kind replaced one at a time or all at once, and two worlds that run alike until an event of small probability. The random permutation in the place of the permutation of ChaCha20 is the model of [Degabriele et al.](#ref-degabriele-2021).
- **The most keys for one value** (section 3.2, format 1.0.0). That a random function from 256-bit keys to 256-bit values gives no value under more than about 68 keys at any of $2^{64}$ messages is a count with the Poisson distribution of mean 1: of the $2^{64}\cdot 2^{256}$ pairs of a message and a value, fewer than one is expected to have 68 keys or more, and about 22 to have 67 or more. That HMAC-SHA-256 behaves so is an assumption, not a result of a paper.
- **HMAC-SHA-256 as a keyed random function** (section 3.3). That HMAC on a Merkle-Damgård hash function whose compression function is ideal, with a block of $d$ bits, an output of $n\le d$ bits and keys of one fixed length below $d-1$ bits, is indifferentiable from a keyed random function, with a term below $13c^2/2^{n}$ for $c\le 2^{n-2}$ evaluations of the compression function in all, and with a simulator that makes at most one evaluation of the random function for each evaluation of the compression function by the attacker, is Theorem 4.4 of [Dodis, Ristenpart, Steinberger and Tessaro](#ref-dodis-2012) (section 4.4); for SHA-256, $d = 512$ and $n = 256$, and the keys of this format have 256 bits. The term reaches 1 at $c = 2^{128}/\sqrt{13}$, about $2^{126}$. With that simulator, $q_h$ of section 3.3 is at most the number of evaluations of the compression function by the attacker; the running time of the simulator does not matter, since the bound of section 3.3 counts evaluations and not time. The theorem, its constant and its count of the queries, in which a query to the construction counts with the evaluations of the compression function that it takes, are those of the full version of the paper, ePrint 2013/382, read in its sections 2 and 4.4. That a bound proven with the random function then holds for the construction is the composition theorem of indifferentiability, Theorem 1 of [Maurer, Renner and Holenstein](#ref-maurer-2004) in its version in the ePrint archive, stated there, with its Definitions 1 and 3, for an advantage that is negligible in a security parameter. [Ristenpart, Shacham and Shrimpton](#ref-ristenpart-2011) prove it with concrete terms for games in which the attacker keeps its state from the start to the end, games of one stage as that of section 3.3 is. For games of more than one stage they show that it fails: a scheme for the audit of stored files is secure with a random oracle and broken with the usual hash constructions that are indifferentiable from one. The paper of Ristenpart et al. is known here from its abstract and from the account of Dodis et al.
- **The bound for many key files** (section 3.3). The bound and its derivation are an argument of this document and not a result of a paper. Its steps are those of format 1.2.0 in section 3.2, with steps 1 to 3 taken together, the checks of the files submitted made at the end of the run, and the events of each step bounded in the last of its worlds. The count of the keys at which a foreign file can be accepted; the factors $\eta$ and $\delta$, from the union bound $\binom{q}{t}/N^{t-1}$ on $t$ files with one salt among $N = 2^{128}-1$ values or with one nonce among $N = 2^{96}-1$, and from $\mathrm{E}[J] = \sum_{t\ge 1}\Pr[J\ge t]$; and the bound $\binom{q_h}{t}\,2^{-256(t-1)}$ on $t$ evaluations at one message with one value, which is the union bound over the sets of $t$ evaluations, are made for this document. $34!$ is below $2^{128}-1$ and $35!$ above it, $100!$ is above $2^{524.7}$, and $9902+2\eta$ is at most 9970.07, below $2^{13.3}$, for $\eta\le 34.04$.
- **The checks of sections 3.1 to 3.3** ([tools/bound_figures.py](tools/bound_figures.py), [tools/toy_format.py](tools/toy_format.py)). The first script computes the figures of sections 2.1 and 3.1 to 3.3, and those of sections 4, 7 and 8 that come from the bounds: among them the values of $\eta$ and $\delta$, the levels at which the terms reach 1, and the constants of the count for a foreign file. It also sets the union bounds of section 3.3 beside the exact distribution of the largest number of equal draws, for up to 1023 values and 128 draws: in all 1187 cases the probability of $t$ equal draws is at most $\binom{q}{t}N^{-(t-1)}$ for $N$ values, and the expected largest number at most the sum of which $\eta$ and $\delta$ are made, with $N$ values. The second runs format 1.2.0 in the model of section 3.3 with small numbers in the place of 256, 128 and 96: keys and values of 8 or 12 bits, a state of 15 to 28 bits with a counter of one bit, and three or seven salts and nonces. It draws the randomness of a run from a seed, so that two worlds of a derivation run on the same randomness, and checks that the worlds of steps 1 to 3, of step 4a and of step 4b run alike in every run without an event of their lists, which a world 3 with one function for every salt, a world 4a with one function for every file and two lists of events with an event left out do not. It also sets four attacks beside the terms of the bound: a key search at a salt of several key files, which stays below $q_h/2^k$ for keys of $k$ bits; foreign files of both formats built against the attacker's evaluations, which pass with a probability below the count $(c+w+2+2m')/2^k$; a search for the key of a block at the nonce of the most files, which gains the factor $\delta$; and two files of one key file with one salt and one nonce, which are one file and reach about $q(q-1)/\big(2\,(2^s-1)(2^v-1)\big)$ for salts of $s$ bits and nonces of $v$. Both scripts need Python 3 and nothing else. What they show at small sizes is evidence for the derivations, not a proof of them.
- **One compression for a message of 48 bytes** (sections 1, 8 and 13). SHA-256 pads a message with one byte `80` and its length in 8 bytes ([FIPS 180-4](#ref-fips-180-4), section 5.1.1), so the inner hash of HMAC takes a message of at most 55 bytes in one block of 64 after the key pad: the 48 bytes of a tweak of format 1.2.0 as well as the 32 of format 1.0.0. That is a count over the standard.
- **A key from half a block** (section 10.4). That a key computed from the first half of a keystream block gives the second half about as often as not follows from the count of the keys that fit (section 7.1); it is an argument of this document and not a result of a paper.
- **The bits of English text** (section 9). The 1 to 1.5 bits per character are a common estimate and are not checked against a source here.
