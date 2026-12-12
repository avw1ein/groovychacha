# Mathematical analysis of GroovyChaCha 1.1.0

GroovyChaCha writes and reads one file format, GroovyChaCha 1.0.0: one AES-256 layer on a 128-bit block in CBC mode, with a secret tweak for every block (the XEX construction), a random salt and IV for every file, and keys, tweaks and tag from HMAC-SHA-256 under a 256-bit key $K$; a phrase gives $K$ through Argon2. This document says what the format gives an attacker, what each attack on it costs, and why the hash function of the format is SHA-256 (section 5). Everything refers to the code in [src/](src/): the cipher is [src/groovychacha_cipher.cpp](src/groovychacha_cipher.cpp), the derivation of the keys [src/keys.cpp](src/keys.cpp), the container [src/container.cpp](src/container.cpp) and SHA-256 with HMAC [src/sha256.cpp](src/sha256.cpp). Items marked **(tested)** are checked by a test of the suite (section 14). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of section 2. **An attack is costed in three things, work, data and memory, and only the first of them is a number of operations** (section 2.1). Claims about the cost of an attack are heuristic arguments about a construction that nobody else has reviewed.

## Contents

1. [The scheme](#1-the-scheme)
2. [Attacker models](#2-attacker-models)
    - [2.1 What an attack costs: work, data and memory](#21-what-an-attack-costs-work-data-and-memory)
3. [The security argument: keys and tweaks from all bits of K](#3-the-security-argument-keys-and-tweaks-from-all-bits-of-k)
4. [Key search](#4-key-search)
5. [The choice of x: why HMAC-SHA-256](#5-the-choice-of-x-why-hmac-sha-256)
    - [5.1 Requirement 1: a key as long as the AES key](#51-requirement-1-a-key-as-long-as-the-aes-key)
    - [5.2 Requirement 2: the quantum level of AES-256](#52-requirement-2-the-quantum-level-of-aes-256)
    - [5.3 Requirement 3: a key as long as the output of HMAC](#53-requirement-3-a-key-as-long-as-the-output-of-hmac)
    - [5.4 Requirement 4: the tag](#54-requirement-4-the-tag)
    - [5.5 Requirement 5: one output, one use](#55-requirement-5-one-output-one-use)
    - [5.6 Conclusion: x = 256](#56-conclusion-x--256)
6. [Attacks on HMAC-SHA-256](#6-attacks-on-hmac-sha-256)
7. [Attacks on the single AES-256 layer and the tweak](#7-attacks-on-the-single-aes-256-layer-and-the-tweak)
    - [7.1 What a file shows of AES](#71-what-a-file-shows-of-aes)
    - [7.2 Why the tweak closes the door to structural attacks](#72-why-the-tweak-closes-the-door-to-structural-attacks)
    - [7.3 What one layer does not give](#73-what-one-layer-does-not-give)
    - [7.4 A tweak used twice](#74-a-tweak-used-twice)
    - [7.5 Equal AES inputs within one file](#75-equal-aes-inputs-within-one-file)
    - [7.6 Simon-type attacks on the tweak](#76-simon-type-attacks-on-the-tweak)
    - [7.7 The mode under superposition queries](#77-the-mode-under-superposition-queries)
8. [Equal plaintext blocks](#8-equal-plaintext-blocks)
9. [Mode properties and key derivation](#9-mode-properties-and-key-derivation)
10. [The phrase: Argon2i and Argon2id with 2 GiB](#10-the-phrase-argon2i-and-argon2id-with-2-gib)
11. [AES-256](#11-aes-256)
    - [11.1 The cipher and this implementation](#111-the-cipher-and-this-implementation)
    - [11.2 What is known about AES-256](#112-what-is-known-about-aes-256)
    - [11.3 How each property meets this scheme](#113-how-each-property-meets-this-scheme)
    - [11.4 What the scheme needs from AES-256](#114-what-the-scheme-needs-from-aes-256)
    - [11.5 The key expansion](#115-the-key-expansion)
12. [Summary of the attacks: work, data and memory](#12-summary-of-the-attacks-work-data-and-memory)
13. [What is not covered](#13-what-is-not-covered)
14. [Where the figures come from](#14-where-the-figures-come-from)
15. [References](#15-references)
    - [15.1 Papers and books](#151-papers-and-books)
    - [15.2 Standards and specifications](#152-standards-and-specifications)
    - [15.3 Statements without a named source](#153-statements-without-a-named-source)

## 1. The scheme

$K$ is 256 bits: the four keys of 16 hexadecimal digits of a key file, or 32 bytes of the output of Argon2 for a phrase (section 10). With $\mathrm{H}_X$ for HMAC-SHA-256 ([RFC 2104](#ref-rfc-2104), [FIPS 180-4](#ref-fips-180-4)) under the key $X$ and the 16-byte salt from the header of the file, the keys of a file are

$$k = \mathrm{H}_K\big(\text{"GroovyChaCha 1.0.0 aes"}\,\|\,\text{salt}\big),\qquad
K_{tw} = \mathrm{H}_K\big(\text{"GroovyChaCha 1.0.0 tweak"}\,\|\,\text{salt}\big),$$

$$K_{mac} = \mathrm{H}_K\big(\text{"GroovyChaCha 1.0.0 mac"}\,\|\,\text{salt}\big),\qquad
\lambda = \mathrm{H}_K\big(\text{"GroovyChaCha 1.0.0 pad"}\,\|\,\text{salt}\big)_{0}:$$

the AES-256 key $k$, the tweak key $K_{tw}$ and the MAC key $K_{mac}$ are 32 bytes each, a whole output, and the mask $\lambda$ of the length byte of the padding is the first byte of its output. The tweaks of the blocks $2j$ and $2j+1$ are the two halves of one output under the tweak key:

$$T_{2j}\,\|\,T_{2j+1} = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.0.0 block"}\,\|\,j\big),$$

with $j$ as 8 bytes, most significant first. Let $E_k$ be AES-256 ([FIPS 197](#ref-fips-197)) under $k$. For the padded plaintext blocks $m_0,\dots,m_{n-1}$ of 16 bytes:

$$u_i = m_i\oplus c_{i-1},\qquad c_i = E_k(u_i\oplus T_i)\oplus T_i,\qquad c_{-1} = \mathrm{IV}.$$

Decryption is $m_i = E_k^{-1}(c_i\oplus T_i)\oplus T_i\oplus c_{i-1}$. Writing $E_i(x) = E_k(x\oplus T_i)\oplus T_i$, the scheme is plain CBC over a family of permutations $E_0, E_1, \dots$ of which each member encrypts exactly one block.

A file is `magic | log2 m, t, p, v | salt | IV | c_0 ... c_(n-1) | tag`: the header of 40 bytes (the magic `47 43 01 00`, that is `G`, `C`, 1, 0; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant, 0 Argon2id and 1 Argon2i; a salt of 16 bytes; an IV of 16 bytes), the $n\ge 1$ blocks, and

$$\text{tag} = \mathrm{H}_{K_{mac}}(\text{header}\,\|\,c_0\,\|\cdots\|\,c_{n-1}),$$

32 bytes. Salt and IV are drawn from the system random generator inside the sealing routine (`seal`) on every encryption. No interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero salt or IV. The padding adds 1 to 16 bytes (section 9), so a message of $b$ bytes gives a file of $40 + 16(\lfloor b/16\rfloor + 1) + 32$ bytes, and the smallest file has 88.

Key material by mode:

| | Key file | Phrase |
|---|---|---|
| $K$ | the 32 bytes of the four keys | 32 bytes of the output of Argon2 over the phrase and the salt |
| $k$, $K_{tw}$, $K_{mac}$, $\lambda$ | HMAC-SHA-256 under $K$, as above | the same |
| Salt | input to every key under $K$ | input to Argon2 and to every key under $K$ |
| Varies per file | the salt, hence every key of the file and every tweak, and the IV | the salt, hence $K$ and everything derived from it, and the IV |

The labels share the prefix `GroovyChaCha 1.0.0 ` and differ in the word after it (`aes`, `tweak`, `mac`, `pad` under $K$; `block` under $K_{tw}$), so every key and every tweak is a domain-separated output of a PRF. $K$ keys HMAC and nothing else: AES gets an output of HMAC, never bytes of $K$.

```mermaid
flowchart LR
    m["m_i (16 B)"] --> X1(("XOR"))
    C["c_(i-1) or IV"] --> X1
    T["T_i"] --> X1
    X1 --> L["AES-256 under k"]
    L --> X2(("XOR"))
    T --> X2
    X2 --> CI["c_i"]
    CI -.-> C
```

## 2. Attacker models

Three settings are used throughout:

- **Classical.** The attacker has classical computation and, at most, classical access to an encryption oracle.
- **Q1.** The attacker has a quantum computer but only classical access to the encryption. This fits stored files: the data must be collected classically and cannot be amplified afterwards; only the attacker's own computation gets a quantum speed-up.
- **Q2.** The attacker can query the encryption in superposition. This is not realistic for file encryption, but it is the model in which the exponential quantum speed-ups ([Simon's algorithm](#ref-simon-1997)) are known, so it is included to show which structures would be exposed if such an oracle existed.

[Shor's algorithm](#ref-shor-1997) does not apply: the scheme is purely symmetric, and how keys are exchanged is outside this analysis. [Grover's algorithm](#ref-grover-1996) finds a $k$-bit key in about $2^{k/2}$ iterations, each running the whole test in superposition; it parallelises poorly, $S$ machines giving only a factor $\sqrt S$. Two further terms are used: an **instance** is one permutation $E_i$, AES under the key of a file between the two XORs of one tweak; the **deployed scheme** is the file format, with the tweak and a fresh salt and IV for every encryption.

### 2.1 What an attack costs: work, data and memory

**An attack has three costs, and more machines buy only two of them.** A level such as $2^{256}$ is a figure of work. Whether an attack can be mounted at all is decided as often by the other two, and this document gives all three for every attack (the table of section 12 has them side by side).

| Cost | What it is | Who supplies it | What more machines give |
|---|---|---|---|
| **Work** | evaluations of AES or of SHA-256 that the attacker makes himself | the attacker | more work: it is spread over as many machines and as much time as he has |
| **Data** | texts encrypted under the key that is attacked; for the structural attacks, texts of one instance or of one AES key. Chosen texts are texts that the key holder encrypts at the attacker's choice | the key holder's machine, text by text, at its own speed | **nothing**: no machine of the attacker makes one text |
| **Memory** | what has to be kept while the attack runs: the texts of a count, a table of a cipher | the attacker | more memory, but all of it has to exist at one time and stay within reach of the computation |

**Key search costs work and nothing else.** A guess of $K$ is tested on the tag of one file: 9 compressions of SHA-256 for the smallest file (section 5.6) and a few hundred bytes of memory. For a cipher without a shortcut it is the cheapest attack, which is why the level of a cipher is given as a number of operations. For this scheme it is $2^{256}$ guesses, or $2^{128}$ Grover iterations (section 4).

**Every other attack in this document is limited by data.** Differential and linear cryptanalysis, slide attacks, period finding and the collision attacks on HMAC compare many texts of one instance, of one AES key or of one MAC key. The format gives an instance one block, an AES key one file and a MAC key one tag (sections 3, 6 and 7). In the deployed scheme the data of these attacks is not costly. **It does not exist, and no amount of work makes it.**

**Data comes at the speed of the key holder's machine.** A year has $2^{24.9}$ seconds. The program encrypts 49 MB/s on one core (section 14), which is about $3.1$ million blocks of 16 bytes a second, or about $2^{46.4}$ blocks in a year:

| What is made | Rate | Whose machine |
|---|---|---|
| guesses of $K$ | 9 SHA-256 compressions each | the attacker's, and he may have any number of them |
| blocks of a file | about $2^{46.4}$ a year on one core | the key holder's, and it is the only one |
| $2^{64}$ blocks of one file, 256 EiB, the birthday bound of a 128-bit block (section 7.5) | about $2^{17.6}$ years of one core, some 200 000 years | the key holder's |
| $2^{128}$ blocks of one file, $2^{132}$ bytes, what a linear distinguisher on AES-256 needs (section 7.3) | about $2^{81.6}$ years of one core | the key holder's |

The attacker multiplies the first row by the machines he has, and nobody multiplies the others. A file is read into memory as a whole (section 9), so a file of one key holder holds what that machine's RAM holds, many orders of magnitude below $2^{64}$ blocks.

**Memory is the data, kept.** A count over pairs of texts finds its pairs by sorting the texts on what must be equal. Every text is held until the count is done, so the memory of such an attack is its data. A collision search among $2^{64}$ blocks holds 256 EiB; among $2^{128}$ tags of 32 bytes, $2^{133}$ bytes.

**Where data has decided.**

- *A block of 64 bits.* In the usual modes equal blocks appear after about $2^{32}$ blocks under one key, 32 GiB, whatever the length of the key. That much data can be had, and there it is the data that sets the limit of the cipher (the Sweet32 attack, [Bhargavan and Leurent](#ref-bhargavan-leurent-2016)). The block of AES has 128 bits, and the same limit lies at $2^{64}$ blocks (section 7.5).
- *AES-256.* The biclique attack takes $2^{254.4}$ computations, less than a factor of four below the key search, and $2^{40}$ chosen texts under one key, where the search needs a few known blocks ([Bogdanov, Khovratovich and Rechberger](#ref-bogdanov-2011); section 11.2). The related-key attack takes $2^{99.5}$ time and as many texts under four keys in a known relation ([Biryukov and Khovratovich](#ref-biryukov-khovratovich-2009); section 11.5): there the data is what decides, because no key holder encrypts under keys that an attacker relates. In this format no input or output of AES is ever visible and the AES keys are independent outputs of a PRF, so none of these attacks has its data (sections 7.1 and 11.3).

**A quantum computer lowers the work and not the data.**

- *Work.* Grover's algorithm takes the square root of a search, with the iterations one after another.
- *Data.* The texts are classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. An attack that tests $2^g$ guesses against $D$ texts takes about $2^{g/2}$ Grover iterations, and $D$ stays $D$. The square root is taken of the guessing and not of the data ([Kaplan et al.](#ref-kaplan-2016-linear): with classical data only the guessing of the key gains). This is the model Q1.
- *Superposition queries.* In the model Q2 the number of queries does fall: to about its square root for differential and linear distinguishers, and to about $n$ for the period-finding attacks (section 7.6). A query of this kind needs the key holder's machine to encrypt a superposition, and a stored file is not such a machine.
- *Memory.* To search stored texts or a table in superposition, a quantum computer needs a memory that it addresses with a quantum state (QRAM). [Jaques and Rattew](#ref-jaques-rattew-2025) survey the proposals and conclude that cheap QRAM that scales is unlikely with the proposals that exist, though not proven impossible; [Jaques and Schanck](#ref-jaques-schanck-2019) give cost models that count the memory of a quantum computation. Both are known here from their abstracts.
- *In this document.* No level that is stated for the scheme depends on whether such a memory can be built: Grover on $K$ needs one file and no memory to speak of.

**How this document counts.** Every attack is listed with its work, its data and its memory. The level of the scheme is the cheapest attack of all, which is the key search, and a data figure does not raise it. A data figure says which attacks the format excludes, and what would be left to an attacker if a tweak were ever used twice (section 7.4). The data figures are those of the cheapest attacks known here. They are not lower bounds.

## 3. The security argument: keys and tweaks from all bits of K

Assume that HMAC-SHA-256 under a 32-byte key is a pseudorandom function (PRF). To an attacker without $K$, the AES key, the tweak key, the MAC key and the mask of a file are then independent and uniform, new for every salt; and every tweak $T_i$ is an independent uniform string of 128 bits, since the two halves of a uniform 256-bit output are independent and uniform. Three things follow, and together they are the security argument of the scheme.

**1. What an attacker sees.** Write $x_i = m_i\oplus c_{i-1}$ for the chained input, which the attacker knows if he knows the plaintext, and $y_i = x_i\oplus T_i$ for the input of AES. Because $T_i$ is uniform, used for this block only and independent of everything before it, $y_i$ is uniform and independent of $x_i$. The ciphertext block is

$$c_i = E_k(y_i)\oplus T_i = x_i\oplus F(y_i),\qquad F(y) = E_k(y)\oplus y .$$

The scheme is therefore a one-time pad on $x_i$ whose pad is $F$ at a secret, uniform point that is never used again. All that a file gives an attacker is the list $F(y_0), F(y_1), \dots$ for independent uniform $y_i$ that he does not see. Choosing the plaintext changes nothing, since $y_i$ stays uniform, and there is no decryption oracle, since the tag is checked first.

**2. What that asks of AES.** Confidentiality holds as long as $F(y)$ at a uniform secret $y$ cannot be told from a uniform string. For a mask $\alpha\ne 0$ the bias of $\alpha\cdot F(y)$ is the correlation of the linear approximation $\alpha\cdot y\oplus\alpha\cdot E_k(y)$, the one with the same mask on both sides of AES. The distribution of $F(y)$ is uniform exactly when all of these correlations are zero, so they are the complete leak (section 7.3 gives what they cost an attacker). This is far less than the XEX proof asks of its cipher. That proof needs a strong pseudorandom permutation because a tweak is used for many blocks; here a tweak is used for one. Two extreme cases show the range:

- With $E_k = \mathrm{id}$, $F = 0$ and the scheme outputs $x_i$ in clear. The cipher is necessary.
- With $E_k$ a fixed public linear map for which $E_k\oplus\mathrm{id}$ is invertible, $F(y)$ is exactly uniform and the scheme is perfectly secret in this model, although such a map is no cipher at all.

Under the PRF assumption AES is therefore not what an attacker has to break. It has to keep the tweak from cancelling, and to keep the tweaks out of sight (section 7.1). The confidentiality of the deployed scheme is carried by the tweak, that is by HMAC-SHA-256.

**3. Key search.** The only secret behind $k$, $K_{tw}$, $K_{mac}$, $\lambda$ and every $T_i$ is $K$, and under the PRF assumption no output helps to find another output or a part of $K$. So **there is no partial-key test**: no guess of fewer than 256 bits can be confirmed or refuted, which leaves brute force over $K$ at about $2^{256}$, or Grover over $K$ for a quantum attacker (section 4). The AES key on its own cannot be searched, because no input or output of AES is ever seen (section 7.1). The cheapest test of a guess does not run the cipher at all: derive the MAC key and check the tag.

**What the argument rests on.**

- **The PRF assumption.** The generic attacks on HMAC-SHA-256 are a search over its 256-bit key and collisions in its 256-bit chaining state, which need about $2^{128}$ queries under one key. A file of $n$ blocks makes four queries under $K$, $\lceil n/2\rceil$ under its tweak key and one under its MAC key. Section 6 lists the published attacks on HMAC-SHA-256 and what each of them needs.
- **One use per tweak.** The tweak depends on the salt and on the block index. The salt has 128 bits, so two files made with one key file share a salt with probability $2^{-128}$ per pair, and about $2^{64}$ files are needed before one such pair is expected. What a shared salt gives is in section 7.4.
- **One layer.** Behind the tweak stands one AES-256 layer and nothing else. If a tweak were ever used twice, the blocks concerned would be protected by AES-256 alone (section 7.4).

## 4. Key search

With no partial-key test (section 3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | AES-256 | GroovyChaCha 1.0.0, key file |
|---|---|---|
| Key bits | 256 | 256: $K$, the key of HMAC-SHA-256 |
| Guesses, classical | $2^{256}$ | $2^{256}$ |
| Grover iterations | $2^{128}$ | $2^{128}$ |
| Cost per guess or iteration | one AES-256 | the tag check: HMAC-SHA-256 for the MAC key and over the file, 9 SHA-256 compressions for the smallest file (section 5.6). The cipher is not needed |
| Data | a few known blocks | one file, any file made with the key file |
| Memory | the round keys | a SHA-256 state and a message block, a few hundred bytes |

AES-256 key search is [NIST](#ref-nist-pqc)'s reference for its highest post-quantum category (category 5); GroovyChaCha with a key file of random keys stands at the same $2^{128}$ Grover iterations.

Where the quantum bound of the whole scheme lies:

| Part | Quantum cost | Reason |
|---|---|---|
| $K$ | $2^{128}$ iterations | Grover on 256 bits; every key of a file is an output of HMAC under $K$ (section 3) |
| The AES key of a file | $2^{192}$ iterations | no input or output of AES is seen, so a test of a guess of the 256-bit AES key needs the 128-bit input of AES as well: a search over 384 bits (section 7.1) |
| MAC key | $2^{128}$ iterations | a 256-bit key, an output of HMAC under $K$ |
| Tag forgery | $2^{128}$ iterations | 256-bit tag; the classical forgery attacks and what they need are in section 6 |
| **Whole scheme, key file** | **about $2^{128}$** | the level of AES-256 |

- This is a cost model of the keys and the tag, not a proof. The MAC key comes from the same secret as the AES key and the tweaks, so the parts are not independent, and nobody else has reviewed the construction.
- In phrase mode the limit is the entropy of the phrase, halved by Grover (section 10).
- **Unicity.** One known block gives 128 bits of constraint against the 256 bits of $K$, and the tag of a file gives 256 more, so one file decides $K$. That is why the test of a guess needs one file and no more.

## 5. The choice of x: why HMAC-SHA-256

Every key of a file, every tweak and the tag are outputs of one function, HMAC-SHA-$x$. This section sets out what the format asks of it and why $x = 256$.

### 5.1 Requirement 1: a key as long as the AES key

GroovyChaCha 1.0.0 encrypts with AES-256. The key $K$ of the format must therefore be at least as long as the AES key: $|K|\ge 256$ bits. A shorter $K$ would cap AES-256 at $|K|$ bits, because every key of a file is a function of $K$ and a search over $K$ finds them all. With $|K| = 256$ the key file of four keys of 16 hexadecimal digits and the 32 bytes of the output of Argon2 match the key of AES-256.

### 5.2 Requirement 2: the quantum level of AES-256

Against a quantum computer, Grover's search over a 256-bit $K$ takes about $2^{128}$ evaluations, the level of AES-256 and of [NIST](#ref-nist-pqc)'s category 5. 256 bits is therefore the smallest $K$ that does not fall below AES-256. A longer $K$ would raise the level of the search for $K$ above that of AES-256, which the format cannot pass on: behind a tweak used twice (section 7.4) the AES-256 key is searched in $2^{128}$ Grover iterations whatever $K$ is.

### 5.3 Requirement 3: a key as long as the output of HMAC

[RFC 2104](#ref-rfc-2104), section 3, says that the key of HMAC should be at least as long as the output $L$ of the hash function: shorter keys are strongly discouraged, because they would decrease the security strength of the function, and keys longer than $L$ are acceptable but do not significantly increase it. With $|K| = 256$ bits the fitting functions are those with $L = 256$: HMAC-SHA-256, or HMAC-SHA-512/256. HMAC-SHA-384 and HMAC-SHA-512 would ask for a key of 384 or 512 bits, which AES-256 cannot use, and they would give tags of 48 or 64 bytes.

### 5.4 Requirement 4: the tag

The tag has $x$ bits. With $x = 256$:

- guessing a tag succeeds with probability $2^{-256}$ for each try, and every try needs the key holder's program to judge it;
- the generic forgery by an internal collision of HMAC needs about $2^{128}$ tagged messages under one MAC key ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995); section 6);
- every file has its own MAC key, because the salt enters it, and one tag.

The data of the forgery is $2^{128}$ tags under one key, and the format gives one. The work of guessing a tag is $2^{256}$ tries, each one a run of the key holder's program.

### 5.5 Requirement 5: one output, one use

One output of HMAC-SHA-256 is 32 bytes: exactly one AES-256 key, or the tweaks of two blocks of 16 bytes. No output is cut into pieces of different use. The AES-256 key is the whole output under its label, and the mask of the length byte is the first byte of its output; the rest of that output is not used.

| | HMAC-SHA-256 | HMAC-SHA-512/256 | HMAC-SHA-384 | HMAC-SHA-512 |
|---|---|---|---|---|
| Output $L$ | 256 bits | 256 bits | 384 bits | 512 bits |
| Key that RFC 2104 asks for | 256 bits: $K$ as it is | 256 bits: $K$ as it is | 384 bits: more than AES-256 can use | 512 bits: more than AES-256 can use |
| Grover on that key | $2^{128}$, the level of AES-256 | $2^{128}$ | $2^{192}$, above what AES-256 passes on | $2^{256}$, above what AES-256 passes on |
| Tag | 32 bytes | 32 bytes | 48 bytes | 64 bytes |
| One output | one AES-256 key, or two tweaks | the same | one AES-256 key and 16 bytes of another use | two AES-256 keys, or four tweaks |
| Test vectors of HMAC in [RFC 4231](#ref-rfc-4231) | yes | none | yes | yes |

### 5.6 Conclusion: x = 256

The format uses HMAC-SHA-256, a key file of 256 bits, 256 bits of output of Argon2, and a tag of 32 bytes. Of the two functions that meet all five requirements, HMAC-SHA-256 is the one implemented; [RFC 4231](#ref-rfc-4231) gives test vectors for it. SHA-256 and HMAC-SHA-256 are implemented from [FIPS 180-4](#ref-fips-180-4) and [RFC 2104](#ref-rfc-2104) in [src/sha256.cpp](src/sha256.cpp). They are the only primitive code of the program that is new to it, and they are checked against the examples of FIPS 180-4 (the empty message, "abc", the message of two blocks, one million times "a") and against test cases 2 and 6 of RFC 4231 **(tested)**. SHA-512 is not in the program.

**The cost of one guess of a key file.** A key of 32 bytes fills half a block of SHA-256, so HMAC uses it as it is. Testing a guess of $K$ on the smallest file takes exactly 9 compressions of SHA-256:

| Step | Compressions |
|---|---|
| HMAC under $K$: the inner and the outer key pad | 2 |
| the message `GroovyChaCha 1.0.0 mac` and the salt, 34 bytes, with the padding of SHA-256 one block | 1 |
| the outer hash over the inner digest of 32 bytes | 1 |
| HMAC under the MAC key: the two key pads | 2 |
| header and one block, 56 bytes, with the padding two blocks | 2 |
| the outer hash | 1 |
| **Total** | **9** |

The tag of a longer file takes one more compression for every 64 bytes. No time for one guess is measured. Memory: one SHA-256 state of 32 bytes and one block of 64 bytes.

## 6. Attacks on HMAC-SHA-256

A guess of $K$ is tested on the tag (section 4), and every key and every tweak of a file is an output of HMAC-SHA-256. This section says what the scheme gives an attacker of HMAC-SHA-256 to work with, which attacks on it are published, and what each of them needs. The generic results are those of the papers named, for HMAC with a hash function whose chaining state has $l$ bits and whose output has $n$ bits; for SHA-256, $l = n = 256$.

**What an attacker has.** HMAC-SHA-256 runs under three keys, each of 32 bytes, less than the block of 64 bytes of SHA-256, so each is used as it is.

| | Under $K$ | Under the tweak key $K_{tw}$ | Under the MAC key $K_{mac}$ |
|---|---|---|---|
| Calls | four for a file: the AES key, the tweak key, the MAC key and the mask of the length byte | $\lceil n/2\rceil$ for a file of $n$ blocks | one for a file |
| Input | a label and the salt: 34 or 36 bytes | a label and a block-pair index: 28 bytes | header and ciphertext: 56 bytes or more |
| Who chooses the input | nobody: the labels are fixed and the salt is random | nobody: the label is fixed and the index is the number of a pair of blocks | nobody: at offset 8 it holds the random salt and IV, 256 bits, and then ciphertext |
| Output | never visible: three outputs are used as keys, and the mask is XORed onto a byte inside the encrypted last block | never visible: the tweaks stay on both sides of AES (section 7.1) | the tag, visible |
| Files under one key | key file: every file made with that key file. Phrase: one, because the salt enters Argon2 | one, because the salt enters the tweak key | one, because the salt enters the MAC key |

An attacker therefore has tags, one for each file, on messages that nobody chose, and no other output. Having plaintext of his choice encrypted does not change that: salt and IV are drawn inside the sealing routine, and every ciphertext block is $x_i\oplus F(y_i)$ at a point $y_i$ that he does not know (section 3).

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
- **Chosen messages.** Each of the same attacks also needs tags on messages that the attacker put together. The scheme makes no such tag. A message under the MAC key holds the random salt and IV, 256 bits, so a given message comes out of the sealing routine with probability at most $2^{-256}$ per file.
- **Known messages alone.** Two files with equal tags would show a collision and no more. A file joined from the head of one file and the tail of another has a valid tag when the chaining states of the two agree at the joint, and they are under different MAC keys. That has probability about $2^{-256}$ and cannot be seen from outside, so it is a guess of the same kind as guessing the tag.
- **Under $K$ and the tweak key.** All of these attacks work from tags. Under $K$ and under the tweak key no output is visible, so they have nothing to work from (section 7.1).
- **Related keys.** The keys have 32 bytes and the block of SHA-256 has 64, and no key of the scheme stands in a fixed relation to another.
- **Quantum attackers.** Files are classical data, so the setting is Q1 and no quantum oracle exists. [Song and Yun](#ref-song-yun-2017) (CRYPTO 2017) prove that HMAC is a pseudorandom function against quantum queries as well if the compression function is one. What remains is Grover on the key, $2^{128}$ iterations (section 4).
- **What a forgery would be worth.** None of the forgery attacks gives $K$ or a plaintext. The MAC key is an output of HMAC under $K$, so finding $K$ from it is the key search again. A forger could have ciphertext of his making decrypted by the key holder, which the tag check otherwise prevents (section 3).

**SHA-256 itself.** [SHA-256](#ref-fips-180-4) has 64 steps. The published attacks on the hash function reach:

| Attack | Steps of 64 | Work, data and memory |
|---|---|---|
| Collision | 31 in practice ([Li, Liu, Wang, Dong and Sun](#ref-li-2024-31), ASIACRYPT 2024; before it [Li, Liu and Wang](#ref-li-liu-wang-2024), EUROCRYPT 2024, with $2^{49.8}$ time and $2^{48}$ memory) | no key and no oracle: a collision of the unkeyed function |
| Semi-free-start collision, with an initial value of the attacker's choice | 39 in practice ([Li, Liu and Wang](#ref-li-liu-wang-2024)) | the same |
| Collision with a quantum computer | 38 ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021), CRYPTO 2021; ePrint 2021/292) | the same |
| Preimage | 45, at $2^{255.5}$; 52 for the compression function alone ([Khovratovich, Rechberger and Savelieva](#ref-khovratovich-2012), FSE 2012) | the same |

The proofs named above ask of the compression function that it is a pseudorandom function. They do not ask that collisions are hard to find ([Bellare, 2006](#ref-bellare-2006)), and a collision of reduced SHA-256 needs no key. No attack on HMAC-SHA-256 with the full hash function that costs less than the generic ones is known here.

**Beside the mathematics.**

- **A phrase.** In phrase mode a guess of the phrase is tested on the tag after one run of Argon2. The tag is only the test; the cost is that of the phrase (section 10).
- **Measurements of the machine.** [Lecomte, Maillard, Moran, Renault and Smith](#ref-lecomte-2026) (TCHES 2026; ePrint 2026/2071) describe a key recovery for HMAC-SHA-256 from side-channel measurements that needs neither control nor knowledge of the input, and evaluate it with an electromagnetic probe on a microcontroller. Such an attack needs a probe at the processor while it computes. The SHA-256 of this program ([src/sha256.cpp](src/sha256.cpp)) is checked against [RFC 4231](#ref-rfc-4231) and for branches and memory addresses that depend on a secret (section 9). Those checks do not cover power or electromagnetic measurements.

**Taken together.** The cheapest published attack on HMAC-SHA-256 that reaches the content of a file is the key search of section 4: $2^{256}$ guesses, or $2^{128}$ Grover iterations, with one file and a few hundred bytes of memory. Everything published below that figure is a forgery or a distinguisher. **It needs tagged messages of about $2^{128}$ SHA-256 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The format gives one tag per MAC key, on a message that nobody can choose.**

## 7. Attacks on the single AES-256 layer and the tweak

The published quantum results that this section uses, known here from their abstracts unless stated otherwise:

- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-linear), *Quantum differential and linear cryptanalysis*, ToSC 2016(1): differential and linear distinguishers get at most a quadratic speed-up in Q2 (about $p^{-1/2}$ queries for a differential of probability $p$); in Q1 the data cannot be amplified, so only the offline key guessing gets a Grover speed-up.
- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-period), *Breaking symmetric cryptosystems using quantum period finding*, CRYPTO 2016: [Simon's algorithm](#ref-simon-1997) in Q2 breaks CBC-MAC, PMAC, GMAC, GCM and OCB with $O(n)$ queries. The Even-Mansour break by the same method is [Kuwakado and Morii 2012](#ref-kuwakado-morii-2012), cited from memory.
- [Leander and May](#ref-leander-may-2017), *Grover meets Simon*, ASIACRYPT 2017: in Q2, whitening keys add essentially nothing, because an FX construction is broken in about the time Grover takes on the inner cipher alone.
- [Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki, Schrottenloher](#ref-bonnetain-2019-offline), *Quantum attacks without superposition queries: the offline Simon's algorithm*, ASIACRYPT 2019: Even-Mansour and FX fall in Q1 with about $2^{n/3}$ classical queries to one instance and comparable quantum time.
- [Anand, Targhi, Tabia, Unruh](#ref-anand-2016), *Post-quantum security of the CBC, CFB, OFB, CTR and XTS modes*, PQCrypto 2016: CBC needs a quantum-secure PRP, with counterexamples otherwise; XTS is not IND-qCPA from a standard-secure PRF.

### 7.1 What a file shows of AES

The tweak is secret and stands on both sides of AES, so **no input and no output of AES is ever visible**. Known plaintext gives, for every block,

$$x\oplus E_k(x) = m_i\oplus c_{i-1}\oplus c_i \qquad\text{for an unknown } x = y_i .$$

That is all. The consequences, each with its three costs:

- **The AES key cannot be searched on its own.** To test a guess of $k$ against one block, the attacker has to find an $x$ with $x\oplus E_k(x)$ equal to the known value, a search over about $2^{128}$ values of $x$ for every guess. One block does not even decide: for a wrong key such an $x$ exists with probability about $1 - 1/e$, as for any random function, so about 390 known blocks are needed before $2^{256}$ wrong keys are all excluded. **Work**: about $2^{256}$ guesses of $k$ times $2^{128}$ for each, $2^{384}$, far above the search for $K$; for Grover a search over the 384 bits of $k$ and $x$ together, $2^{192}$ iterations. **Data**: about 390 known blocks of one file. **Memory**: negligible.
- **The tweaks stay hidden.** To learn $T_i$ the attacker would need $y_i$, which means inverting $y\mapsto E_k(y)\oplus y$ without $k$. So no output of HMAC-SHA-256 under $K$ or under the tweak key ever reaches him: he sees only what AES makes of them. Compare two simpler constructions: HMAC output XORed onto the data would give a byte of HMAC output for every known byte of plaintext, and a linear map in place of AES would let $c_i\oplus x_i = (E\oplus\mathrm{id})\,y_i$ be solved for $y_i$ and so for $T_i$. Under the PRF assumption this adds nothing; it matters only if HMAC-SHA-256 has a property that needs known outputs to be used, and none is known (section 6).
- **No known pair of $E_k$.** Every known plaintext block is a known pair of $E_i$, an instance that encrypts nothing else. The attacks on AES-256 of section 11.2 need pairs of $E_k$ itself, and a file has none.

### 7.2 Why the tweak closes the door to structural attacks

Differential cryptanalysis, slide attacks and the other structural attacks compare texts under the **same** permutation with a known input difference. Here block $i$ is encrypted by $E_i$ and block $j$ by $E_j$; relative to $E_k$ their inputs differ by $\Delta u\oplus T_i\oplus T_j$ and their outputs by $\Delta c\oplus T_i\oplus T_j$, where $T_i\oplus T_j$ is an unknown PRF output. The attacker therefore knows neither the input nor the output difference of AES for any two blocks, in this file or in any other file, because the salt enters the tweak key and the AES key. There is no pair to analyse. The same holds for any attack that needs a repeated input of AES across blocks, and it holds in Q2 as well: a superposition query to the encryption carries a fresh salt and IV, so even such a query reaches a family $\{E_i\}$ under a fresh AES key that is never queried again.

Linear cryptanalysis is the one exception: an approximation with the same mask on both sides passes through the tweak (section 7.3).

This depends on the salt and the IV being fresh for every encryption, which [src/container.cpp](src/container.cpp) enforces: both are drawn inside `seal` from the system random generator, no interface accepts them from a caller, and an all-zero value or a failure of the generator stops the program with error 14. The tweak alone would not prevent a repeat across files, since a constant XOR is transparent to differences; the randomisation does.

| Attack on AES through the tweak | Work | Data | Memory |
|---|---|---|---|
| Differential, slide, integral, biclique | — | pairs or structures of texts of one instance with known differences; the format gives one text per instance and no known difference | — |
| Equal-mask linear distinguisher (section 7.3) | a count over the data | about $2^{128}$ known blocks under one AES key, that is in one file: $2^{132}$ bytes | a few counters: the data is counted as it comes |

### 7.3 What one layer does not give

**The leak is the equal-mask correlations of AES-256.** For a mask $\alpha$, $\alpha\cdot F(y_i)$ is biased by the correlation $c_\alpha$ of $\alpha\cdot y\oplus\alpha\cdot E_k(y)$ (section 3). If AES-256 under the key of a file behaves as a random permutation, the expected square of such a correlation is about $2^{-128}$, so a typical $|c_\alpha|$ is about $2^{-64}$. To see a correlation $c$ takes about $c^{-2}$ samples: **$2^{128}$ known blocks under one AES key, and the AES key of a file encrypts that one file.** The design of AES puts every linear trail over four rounds below a correlation of $2^{-75}$ (section 11.2), so no single trail through the fourteen rounds comes near $2^{-64}$. Even with the data, the result would be a distinguisher on one file, not a key and not a plaintext.

**There is no second line of defence.** The format has one AES layer and nothing behind it. Should the tweak ever fail, through a repeated salt (section 7.4) or through a fault in an implementation that drops it, the blocks concerned are protected by AES-256 alone:

| | Work | Data | Memory |
|---|---|---|---|
| AES-256 in CBC without the tweak: key search | $2^{256}$; $2^{128}$ Grover iterations | a known block | the round keys |
| the same with the biclique attack | $2^{254.4}$ | $2^{40}$ chosen texts under one key | $2^{8}$ |

Behind the tweak, $2^{256}$ is a work figure without a data figure to raise it, the same work as the search for $K$. The format therefore does not allow the tweak or the randomisation to be switched off, and the tests check that two encryptions share neither salt, IV nor first block **(tested)**.

### 7.4 A tweak used twice

A tweak is used twice only when two files have the same AES key and the same tweak key, which needs two files made with one key file and the same random salt of 128 bits. Among $N$ files of one key file that happens with probability about $N^2/2^{129}$: about $2^{-65}$ for $2^{32}$ files, and an even chance near $2^{64}$ files. In phrase mode the salt enters Argon2 as well, and two files share a $K$ only with the same phrase and the same salt.

If it happened, the two files would share every key and every tweak, and their IVs would differ. Blocks at equal positions would then be two texts of one instance $E_i$, with an input difference $\Delta u$ that the attacker knows with known plaintext and an output difference $\Delta c$ that he sees: a known pair of differences of AES-256 under one key. Those blocks lie behind AES-256 alone, **about $2^{256}$ work classically and $2^{128}$ Grover iterations**, with the two files as data and negligible memory. The two files also share the MAC key, so two tags under one key exist. Equal plaintext blocks at equal positions with equal chain values would show as equal ciphertext blocks.

### 7.5 Equal AES inputs within one file

Within one file all blocks go through one AES key. Two blocks have equal inputs of AES, $y_i = y_j$, at the rate of random 128-bit values: **an even chance needs about $2^{64}$ blocks, 256 EiB, in one file**, and a file is read into RAM as a whole. Even then the attacker cannot see it, because the tweaks are secret: $y_i = y_j$ means $x_i\oplus x_j = T_i\oplus T_j$, with an unknown right-hand side.

The same holds for equal ciphertext blocks. In plain CBC, $c_i = c_j$ shows $m_i\oplus m_j = c_{i-1}\oplus c_{j-1}$ (the Sweet32 attack on 64-bit blocks, [Bhargavan and Leurent](#ref-bhargavan-leurent-2016)). Here $c_i = c_j$ needs about $2^{64}$ blocks for an even chance, and the tweak turns the leak into $m_i\oplus m_j = c_{i-1}\oplus c_{j-1}\oplus T_i\oplus T_j$, with an unknown right-hand side. **Work**: a sort of the blocks. **Data**: $2^{64}$ blocks of one file. **Memory**: those blocks, 256 EiB. **Result**: an equation in unknown tweaks.

### 7.6 Simon-type attacks on the tweak

For a fixed block index $i$, $E_i(x) = E_k(x\oplus T_i)\oplus T_i$ is an FX construction around AES-256 with the same whitening on both sides. Each known period-finding attack needs a shape and a number of queries to one instance:

- **Even-Mansour** ([Kuwakado and Morii 2012](#ref-kuwakado-morii-2012); offline version in Q1 by [Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): $E(x) = P(x\oplus k_1)\oplus k_2$ with $P$ public. Here AES is keyed. Not applicable.
- **FX, Grover meets Simon** ([Leander and May 2017](#ref-leander-may-2017)), Q2: for the right guess of the 256-bit AES key $k$, the function $x\mapsto E_i(x)\oplus E_k(x)$ has the period $T_i$, so a Grover search over $k$ with [Simon](#ref-simon-1997) inside would find $k$ in about $2^{128}$ iterations, each with about 128 superposition queries to the one instance $E_i$, and then $T_i$. **Work**: about $2^{128}$ Grover iterations. **Data**: superposition queries to one instance, about $2^{135}$ in all. **Memory**: the qubits of the circuit. That data does not exist for files: an instance encrypts one classical block, files are made by the owner's machine only, and a superposition query to the encryption would carry a fresh salt and so a fresh AES key and fresh tweaks. One query reaches a function that is never queried again, and Simon needs $O(n)$ queries to one function.
- **Offline Simon in Q1** ([Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): trades about $2^{n/3}$ classical queries to one FX instance, $2^{43}$ for $n = 128$, for a Grover search over the inner key with Simon reusing the stored queries. **Data**: $2^{43}$ texts of one instance. The format gives one.
- **Independent tweaks, not a geometric sequence.** XTS derives its tweaks as $\Delta_0\cdot\alpha^i$ in $\mathrm{GF}(2^{128})$, so consecutive tweaks are related by a public linear map. Here every $T_i$ is a PRF output, so no linear relation between $T_i$ and $T_j$ exists for Simon to exploit across indices (section 9).
- **Period finding on the mode.** [Kaplan et al.](#ref-kaplan-2016-period) break CBC-MAC and GCM by constructing a function of the message that is periodic in a key-dependent value. CBC encryption with a fresh random IV per query is not such a function, and here each query also has a fresh salt.

None of the Simon-type attacks obtains a function with a hidden period from the deployed scheme. This is an argument about shapes and about data, not a proof of qPRP security of AES.

### 7.7 The mode under superposition queries

[Anand et al.](#ref-anand-2016) show that CBC and [XTS](#ref-ieee-1619) are not IND-qCPA secure from a standard-secure PRP alone, but CBC is from a quantum-secure PRP. The deployed scheme differs from their CBC in three ways, none of which is a proof:

1. Each block is encrypted by its own permutation $E_i$ (XEX inside CBC), so the chaining never feeds two blocks through the same permutation.
2. The salt is fresh per encryption, so every query, superposition or not, meets a fresh AES key and a fresh family $\{E_i\}$. The IND-qCPA counterexamples and the Simon attacks all query one fixed keyed function many times.
3. The IV is random.

What the Q2 security of the deployed scheme then rests on is that $E_i$ behaves as a strong pseudorandom permutation under a *single* superposition query, a smaller requirement than the quantum-secure PRP of [Anand et al.](#ref-anand-2016), and not shown for AES. The scheme's quantum security beyond Grover rests on never reusing an instance, which the file format enforces. Standard AES-GCM and CBC-based schemes are likewise not secure against superposition queries; the sensible assumption for both is that no such oracle exists.

## 8. Equal plaintext blocks

**Why the tweak makes chaining a second line.** With $m_i = m_j$ at different positions, the inputs of AES are $m_i\oplus c_{i-1}\oplus T_i$ and $m_j\oplus c_{j-1}\oplus T_j$, already unrelated by the tweak alone. Chaining is kept because it costs one XOR per block and makes $c_i$ depend on the whole prefix of the message, which the tweak alone does not provide.

**Tested.** The unit tests in [test/test_primitives.cpp](test/test_primitives.cpp):

- encrypt the blocks $A, B, A$ and require blocks 0 and 2 of the ciphertext to differ in at least 34 of 128 bits;
- feed the same input to AES at block 0 and at blocks 1 and 2, and require unrelated outputs;
- require the two tweaks of a pair to differ in at least 34 of 128 bits, and the tweak pairs of indices that differ in any one of the 8 bytes of the index to differ in at least 80 of 256 bits;
- require a changed bit of the AES key or of the tweak key to change the ciphertext;
- require one changed bit or byte at the input of a block to change between 34 and 94 of the 128 output bits, in both directions;
- seal the same plaintext twice and require the two containers to share neither salt, IV nor first block.

## 9. Mode properties and key derivation

| Property | Result |
|---|---|
| Determinism | Random salt, IV and padding: the same message encrypts to unrelated ciphertext **(tested)**. |
| Padding | Always at least one byte and at most one block (`pad16`): random fill, and a last byte that holds the number of data bytes of the last block (0 to 15) in its low four bits and four random bits above them, XORed with the mask $\lambda$. The mask adds nothing to the security, since the length byte is inside the encrypted and authenticated block. `unpad16` runs only after authentication and wipes what it removes. |
| Integrity | Encrypt-then-MAC with HMAC-SHA-256 over header and ciphertext, compared in constant time (`ct_equal`), checked before any decryption. Truncation, a changed byte anywhere, another magic and a wrong key all fail with error 13 **(tested)**. |
| Oracles | Every failure of a container returns the same error 13, so there is no padding or length oracle. The checks of magic, size and KDF bytes fail before the KDF runs and are therefore faster, but they depend only on public data. |
| KDF bytes and denial of service | In phrase mode the KDF runs before the tag can be checked, since the MAC key comes from it. Decryption accepts only the two sets of KDF bytes that encryption writes (`kdf_written`), so a file cannot make a guess cheap for whoever opens it, and it cannot ask for more than the default work: 2 GiB and 6 passes of Argon2i, or 2 GiB and 1 pass of Argon2id. Any other bytes are error 13 before Argon2 runs **(tested)**. The memory is checked against what the machine has before it is allocated (error 7). |
| Error propagation | Moot: damaged data is rejected whole. At the cipher level, as in any CBC, one flipped bit in $c_i$ garbles $m_i$ fully and flips exactly the same bit in $m_{i+1}$, which is why the MAC is required. |
| Repeated blocks | Equal plaintext blocks give unrelated ciphertext blocks (section 8) **(tested)**. |
| Full-block collisions | about $2^{64}$ blocks in one file for an even chance, and the tweak masks even that leak (section 7.5). |
| Data ceiling | The program reads the whole file into memory, so the practical limit per file is RAM. |
| Timing of the cipher | AES-256 is either the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), chosen at run time, or the bitsliced portable code ([src/aes.cpp](src/aes.cpp)) with no table, no branch and no memory address that depends on key or data. Both give the same bytes **(tested)**. On arm64 the data-independent timing mode (DIT) is switched on where the CPU has it. Encryption and decryption time depends only on the size of the file. |
| Cost | One AES-256 encryption per block, one HMAC-SHA-256 call per two blocks for the tweaks (two compressions with the pad states computed once), a quarter of a compression per block for the tag, and three XORs of 16 bytes per block. |
| Memory hygiene (Linux) | Core dumps are off (`RLIMIT_CORE` 0) and the process is not dumpable (`PR_SET_DUMPABLE` 0), so a crash leaves no core file and processes of the same user cannot read its memory. Every buffer that holds data or a secret is wiped by its allocator before it is released, so growth leaves no stale copy; blocks of 64 KiB and more get a mapping of their own that is excluded from core dumps (`MADV_DONTDUMP`). The key file and the phrase are read without stdio into locked memory (`mlock`, as far as `RLIMIT_MEMLOCK` allows) that is wiped. Keys, round keys, the keyed HMAC states and the KDF intermediates are wiped in destructors, on error paths too: a failure is an exception that unwinds to `main`, so the destructors run. A window of the stack is locked and wiped before the program ends (`lock_stack`, `scrub_stack`), and the process ends with `_exit`. The 2 GiB of Argon2 are a `memfd_secret` mapping when the kernel has it (Linux 5.14 and later) and the limits allow, which the kernel never swaps and removes from its own direct map; otherwise they are locked with `mlock` where the limit allows, and else they can be swapped out, which `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` makes error 15. The residue scan of the end-to-end test searches the memory of the exited process, after encryption, decryption and a failed authentication: the phrase, the text and bytes of the key file, the plaintext, and for a container the AES key and its round keys, the tweak key and its keyed HMAC state, the MAC key and the tweaks of the first two blocks are found nowhere, and a control mark on the heap and on the stack is found **(tested)**. Root, a debugger with the rights for it and hibernation, which writes all RAM to disk, are outside what any of this stops; encrypted swap closes the gap of a table that is not locked. |
| Memory hygiene (Windows) | The same allocators, wiping and stack window, with `VirtualAlloc` and `VirtualLock` (after raising the working set) in place of `mmap` and `mlock`; there is no `memfd_secret`, so the 2 GiB of Argon2 are locked where the working set allows and can be paged out otherwise (`requirelock` makes that error 15). Blocks of 64 KiB and more, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps. The access list of the process and of its thread gives the owner no right to read or write its memory, and mitigation policies forbid code generated at run time, extension points, remote images and child processes. The process ends with `TerminateProcess`. The residue scan runs on Windows with the scan binary, which searches the committed private memory of the exited process (`VirtualQuery`) for the same values; the end-to-end test checks this on the Windows runners. An administrator and a process with the debug privilege are outside what any of this stops. |
| CRC-32 (e-mail form) | Unkeyed, detects damage in transmission only. The HMAC is the authentication. |

**Key derivation.**

- **All four keys from all of $K$.** $k$, $K_{tw}$, $K_{mac}$ and $\lambda$ are outputs of HMAC-SHA-256 under the 32 bytes of $K$ at four inputs that differ in the label, each with the salt. Every key depends on every bit of $K$ and on the salt; two files never share a key unless they share a salt (section 7.4). The keys are checked against an implementation that shares no code with the program **(tested)**.
- **Separate keys.** $K$ keys HMAC and nothing else. AES gets an output of HMAC, tweaks and tag are computed under two further outputs. No key bytes are used by two primitives, and a key of one use says nothing about the key of another under the PRF assumption.
- **The key file.** Four keys of 16 hexadecimal digits, one per line, the first word of a line; the rest of the line is a comment, empty lines and lines that start with `;` are skipped, and what follows the fourth key is not read. All 256 bits count. Decoding a digit has no branch and no table index that depends on it (`hex_digit`) **(tested)**. A key file that cannot be read this way is error 5, which names the file and never its contents.
- **The cost of the derivation.** Ten compressions of SHA-256 for a file: two for the key pads of $K$ and two for each of the four keys.

**The per-block tweak.** The tweak is the XEX construction ([Rogaway, 2004](#ref-rogaway-2004); the core of [XTS](#ref-ieee-1619)) around AES-256: $E_i(x) = E_k(x\oplus T_i)\oplus T_i$ with $T_i$ a PRF output of the key, the salt and the block index. The choices behind it:

- **Same mask on both sides.** With $E_k = \mathrm{id}$ the masks would cancel and the scheme would output $u_i$ in clear, so AES is necessary. Because every mask is used once, the scheme asks of AES only that $E_k(y)\oplus y$ at a secret random $y$ looks random (section 3). A construction that masked one side only would be HMAC output XORed onto the data and would show that output to anyone with known plaintext; with both sides masked an attacker sees $E_k(y)\oplus y$ and never a $T_i$ (section 7.1).
- **Secret, not public, masks.** A public value for every block (a counter, a hash of the index) would leave the input and output differences of AES known to the attacker and change nothing. The mask must be a PRF of the key.
- **Independent masks, not a geometric sequence.** XTS derives its masks as $\Delta_0\cdot\alpha^i$ in $\mathrm{GF}(2^{128})$, related by a public linear map. Here every $T_i$ is a fresh PRF output, so $T_i\oplus T_j$ is unknown for every pair. This costs one HMAC call for every two blocks instead of one multiplication for every block, and it is why no two blocks have a known difference (section 7.2) and why no Simon-type attack finds a linear relation between masks (section 7.6).
- **Two tweaks from one output.** One output of HMAC-SHA-256 is 32 bytes and a tweak is 16, so one call gives the tweaks of the blocks $2j$ and $2j+1$ (section 5.5). The two halves of a uniform output are independent and uniform.
- **The salt in the tweak key.** The salt is random for every file and covered by the tag. It enters the tweak key, so two files made with one key file share no tweak unless their salts are equal (section 7.4). In phrase mode the salt changes $K$ as well; including it again is harmless.
- **Domain separation.** Every use of HMAC under one key has a label of its own: the name of the format and a word (`aes`, `tweak`, `mac`, `pad` under $K$, `block` under the tweak key). No two uses under one key ever have the same input, and a later format with another name in its labels gives the same key file unrelated keys.
- **Chaining kept.** CBC inside the tweak costs one XOR and makes $c_i$ depend on the whole prefix of the message (section 8).

**Constant-time verification (tested, not proved).** The tests with the label `constant-time` check, for AES-256 (the portable code: key expansion and encryption, both directions), SHA-256, HMAC, BLAKE2b, the comparison of tags, `hex_digit`, the derivation of the keys, the cipher, `pad16`, `seal`, Argon2i and the canonical form of a phrase: (1) with Valgrind's Memcheck, secrets marked as uninitialised, that no conditional jump and no memory address depends on them, with g++ and clang++ at -O0, -O2 and -O3, and that a deliberate leak is caught (`ct_valgrind`, `ct_valgrind_detects_a_leak`); (2) that `hex_digit` has no conditional branch and the functions that make the canonical form of a phrase no division instruction (`ct_branches`); (3) with `GROOVYCHACHA_TIMING_TESTS=ON`, a statistical timing test ([Welch's t](#ref-welch), fixed against random inputs) that fails when $|t| > 10$ in all three rounds (`ct_timing`). This shows that the compilers used did not introduce a branch or a data-dependent address and that no timing difference of the size these tests can resolve exists on the machines they run on. It does not cover other compilers, other CPUs or microarchitectural effects below the noise. Valgrind and the timing test run on native builds; for arm64 they need an arm64 machine, because they do not run, or mean nothing, under emulation. Out of scope by design: Argon2id (section 10) and `unpad16`, which runs after authentication on a length that the size of the output shows anyway.

## 10. The phrase: Argon2i and Argon2id with 2 GiB

- **Canonical form.** The phrase is first brought into a canonical form, which is part of the file format: it must be well-formed UTF-8 without control characters; it is normalised to NFKC ([Unicode 18.0.0](#ref-unicode)) with the default-ignorable code points removed; a byte order mark, a carriage return and trailing spaces are removed. At least 20 and at most 1000 code points must be left, and the line that is read holds at most 16000 bytes. The same rules hold for encryption and decryption, so a phrase gives the same keys on every system however it is typed: composed or decomposed accents, full-width forms, the kinds of space. Case and look-alike characters are not merged. An attacker who guesses phrases never had to try those spellings apart, because a guess is a text too. A phrase of random printable ASCII is not changed at all.
- **Argon2.** Argon2 ([RFC 9106](#ref-rfc-9106), version 0x13) over the canonical phrase and the 16-byte salt gives the 32 bytes $K$; from $K$ on everything is as with a key file. The implementation is the project's own, with BLAKE2b, and passes the vectors of RFC 9106 for both variants and vectors of the reference implementation **(tested)**.
- **Parameters.** $m = 2^{21}$ KiB (2 GiB) and $p = 4$ lanes for both variants. Argon2i, the default, has $t = 6$ passes (header bytes `15 06 04 01`); Argon2id has $t = 1$ pass (`15 01 04 00`), the first recommendation of [RFC 9106](#ref-rfc-9106), section 4. The lanes are computed one after another.
- **The two variants.** A phrase goes through Argon2i unless the word `argon2id` or `GROOVYCHACHA_ARGON2ID=1` asks for Argon2id when encrypting; `argon2i` and `GROOVYCHACHA_ARGON2I=1` name the default. A word goes before a variable, and with both variables set Argon2i is used. The variant is byte 7 of the header and an input of Argon2's initial hash, so the two variants give different keys for the same phrase and salt, and the tag covers the byte. Decryption reads the variant from the header. **Why six passes:** [RFC 9106](#ref-rfc-9106), section 7.2, gives the best known time-memory attacks on Argon2i, a reduction of the time-area product by a factor of 3 for 3 passes at 1 GiB, growing by about 0.5 with every doubling of memory, and says that the passes must exceed the binary logarithm of the memory minus 26 to prevent them completely. With memory counted in bytes ($2^{31}$) that is more than 5, so $t = 6$; the RFC does not state the unit, so this is the reading that is safe either way. For Argon2id with one pass the best known attack, the low-storage attack on its first half together with the ranking attack on its second half, reduces the time-area product by a factor of about 2.1 (the same section of the RFC). Argon2i is the default because it addresses its memory independently of the phrase, which a machine that shares its processor with code that its owner does not trust needs (below).
- **Work per guess.** $t\cdot m$ block compressions, $6\cdot 2^{21}$ with Argon2i and $2^{21}$ with Argon2id, each two BLAKE2b-style rounds over 1 KiB, plus a few BLAKE2b hashes and the 9 SHA-256 compressions of the tag check. Argon2i adds 7.6 s and Argon2id 1.8 s to the running time of the program (section 14). **Memory per guess: 2 GiB.** **Data: one file.** All output bytes come from the same memory-hard computation, so a test through the structure of the plaintext saves nothing.
- **Memory-hardness.** An attacker who keeps less than the full 2 GiB must recompute the missing blocks; for Argon2i the six passes are what stands against the known trade-offs. A GPU or ASIC must give every parallel guess its own 2 GiB and its own memory bandwidth, which removes most of the advantage over a CPU that a cheap hash-based KDF would give. **Here memory is a cost that the attacker pays for every guess in parallel: $2^{30}$ guesses at once need $2^{61}$ bytes of RAM.**
- **Strength.** The number of guesses times that cost. The 20 code points of the minimum are set for random input: 20 printable ASCII characters carry about 131 bits, and 39 carry 256 (6.57 bits each), as do about 20 Diceware words. English text carries about 1 to 1.5 bits per character, so a 20-character sentence gives only $2^{20}$ to $2^{30}$ guesses, and 171 to 256 characters of it are needed for 256 bits. The level of section 4 applies to random keys, and a key file reaches it directly.
- **Quantum.** Grover halves the entropy: $H$ bits of phrase entropy give about $2^{H/2}$ iterations, each a reversible Argon2 over 2 GiB of memory. That makes each iteration expensive; no published cost of it is known here. To reach $2^{128}$ quantum security from a phrase takes 256 bits of entropy: about 39 random printable characters, or 171 to 256 characters of English text. Any AES-256 key made from a phrase has the same limit. In this mode the phrase, not the 256-bit key, is the limit for every attacker.
- **Human factor.** The phrase is the only part of the system chosen by a person, and a memorable phrase follows the statistics of a language, which is what a guessing program exploits. Typing errors, reuse and disclosure are not addressed by any KDF. A random string from a password manager, or a key file, avoids this.
- **Side channels.** With Argon2i every address of the 2 GiB table is computed from public values (pass, lane, slice, position, the parameters) and never from the phrase, so observation of the cache during the KDF learns nothing about it; the `constant-time` tests check this with Valgrind for a secret phrase through Argon2i. Argon2id addresses its memory by data derived from the phrase from the second half of its first pass on, so on a shared machine observation of that access pattern can test phrase guesses offline; its first half is data-independent, and the trade-off attacks that pure data-independent addressing permits are blocked by the dependent half. This is the compromise [RFC 9106](#ref-rfc-9106) recommends. Before the KDF, with either variant, the phrase is brought into its canonical form without a branch, a memory address or a division that depends on its characters: every Unicode table is read from its first entry to its last for every character, a choice is made with a mask, and the order comes from a sort whose comparisons are fixed by the number of its elements ([Knuth](#ref-knuth-1998), algorithm 5.2.2M). A local observer can learn the length of the line that is typed, the length of its canonical form and that a phrase was refused; the characters stay hidden. The terminal and the keyboard driver are outside the program.
- **Resource check.** Before the 2 GiB are allocated, the program compares the requirement with `MemAvailable` from `/proc/meminfo` and with the address-space and data limits of the process (on Windows: the free physical memory, the free commit limit and the memory limit of a job object), and stops with error 7 if either is too small; without this, Linux would overcommit the allocation and kill the process when the pages are touched. The check reads only public data and runs before any key material is derived **(tested)**.
- **Header limits.** The KDF bytes are read before the tag can be checked. When a file is read they must be one of the two sets that encryption writes; anything else is error 13 before the phrase is used ([src/keys.cpp](src/keys.cpp), `kdf_written`). A file therefore cannot make the phrase of whoever opens it go through a small table or fewer passes, where a guess is cheap. Changing the bytes changes the keys, so a modified header also fails authentication. A container made with a key file carries the bytes of Argon2id (`15 01 04 00`); nothing reads them, and the tag covers them.

## 11. AES-256

Sections 3 to 10 treat AES-256 as a random permutation for every key. This section says what is known about the real cipher, how each known property meets the scheme, and what the scheme needs from it. The results quoted are the standard ones of the open literature and are cited from memory, not checked against the papers; what is said of the key expansion in section 11.5 follows the text of the standard.

### 11.1 The cipher and this implementation

AES ([FIPS 197](#ref-fips-197), 2001) is the cipher Rijndael of Joan Daemen and Vincent Rijmen with a block of 128 bits, chosen in 2000 in an open competition. AES-256 has a 256-bit key and 14 rounds on a state of 4 by 4 bytes. A round replaces every byte by the S-box (the inverse in the field of 256 elements followed by an affine map), rotates the rows of the state by 0 to 3 places (ShiftRows), multiplies every column by a fixed matrix over that field (MixColumns; left out in the last round) and XORs a round key. The key expansion makes the 15 round keys of 128 bits from the key (section 11.5; [Daemen and Rijmen](#ref-daemen-rijmen-2002)).

[src/aes.cpp](src/aes.cpp) is this cipher and nothing else: no round, table or schedule is changed, so the published analysis applies as it stands. Its portable code is bitsliced, works on four blocks of 16 bytes at once and holds one bit of every byte in a machine word ([Käsper and Schwabe](#ref-kasper-schwabe-2009) describe a bitsliced AES that resists timing attacks), with the S-box and its inverse as boolean circuits of [Boyar and Peralta](#ref-boyar-peralta-2010), 113 and 121 gates ([src/aes_sbox_ct.h](src/aes_sbox_ct.h)): no table, and no branch or address that depends on a secret. Where the CPU has AES instructions and the build has the code for them ([src/aes_x86.cpp](src/aes_x86.cpp) with AES-NI on x86-64, [src/aes_arm.cpp](src/aes_arm.cpp) with the ARMv8 Cryptography Extensions on arm64; the CMake option `GROOVYCHACHA_HW_AES`), they are used instead, chosen at run time. Both circuits are checked on all 256 bytes against the S-box computed from its definition, both implementations against the vectors of [FIPS 197](#ref-fips-197) (appendix C.3) and [SP 800-38A](#ref-sp-800-38a) (F.1.5), and the portable code against the instructions of the CPU on random keys and blocks **(tested)**.

### 11.2 What is known about AES-256

| Property or attack | Work | Data | Memory |
|---|---|---|---|
| Exhaustive key search | $2^{256}$ | a few known blocks | the round keys |
| Bicliques on the full AES-256 ([Bogdanov, Khovratovich and Rechberger, 2011](#ref-bogdanov-2011)): exhaustive search with a saving of less than a factor of four | $2^{254.4}$ | $2^{40}$ chosen texts under one key | $2^{8}$ |
| Reduced rounds, one key: 9 of the 14 rounds ([Derbez, Fouque and Jean, 2013](#ref-derbez-2013)) | about $2^{203}$ | about $2^{120}$ | about $2^{203}$ |
| Differential and linear cryptanalysis: the cipher is designed against both (the wide trail strategy); any four rounds have at least 25 active S-boxes, which puts a differential trail over four rounds below $2^{-150}$ and the correlation of a linear trail below $2^{-75}$ ([Daemen and Rijmen](#ref-daemen-rijmen-2002)) | no attack on the full cipher | pairs of texts under one key, with known inputs and outputs | — |
| Integral (Square) attack: 6 rounds in the first analysis ([Daemen, Knudsen and Rijmen, 1997](#ref-daemen-knudsen-rijmen-1997)), 8 rounds of AES-256 ([Ferguson et al., 2000](#ref-ferguson-2000)) | reduced rounds only | structures of chosen texts under one key | reduced rounds only |
| Related keys: the full AES-256 ([Biryukov and Khovratovich, 2009](#ref-biryukov-khovratovich-2009); section 11.5) | $2^{99.5}$ | $2^{99.5}$ texts under four keys in a known relation | — |
| Grover's algorithm ([Grassl, Langenberg, Roetteler and Steinwandt, 2016](#ref-grassl-2016), count the gates and qubits of the circuit) | about $2^{128}$ iterations | a few known blocks | a circuit of some thousands of qubits |

- **Group structure.** The round functions of Rijndael generate the alternating group ([Wernsdorf, 2002](#ref-wernsdorf-2002)): AES is not a group.
- **Complementation and special classes of keys.** No complementation property, and no class of keys with special properties is known.
- **Block length.** 128 bits: in the usual modes collisions between blocks appear after about $2^{64}$ blocks.
- **Software side channels.** An implementation with S-box tables leaks the key through the cache ([Osvik, Shamir and Tromer, 2006](#ref-osvik-2006)). That is a property of such code, not of the cipher, and this program has no such table.
- **Status.** [FIPS 197](#ref-fips-197) is in force and AES-256 is an approved algorithm. Key search on AES-256 defines the highest of the [NIST post-quantum categories](#ref-nist-pqc), category 5.

In a quarter of a century of public analysis no attack on the 14 rounds under one key is known that gains more than a factor of four on a key search; the attacks below $2^{254}$ need keys in a known relation. **Every attack in the table needs texts under one AES key, or under related keys, with their inputs or their outputs known.**

### 11.3 How each property meets this scheme

| AES-256 property | In the deployed scheme |
|---|---|
| 256-bit key | cannot be searched on its own: no input or output of AES is visible, so a guess of the key comes with a search over the input of AES, 384 bits in all (section 7.1) |
| 128-bit block | equal inputs of AES after about $2^{64}$ blocks of one file, invisible behind the tweak (section 7.5) |
| Bicliques, reduced-round and integral attacks | need inputs and outputs of AES under one key, chosen in structures; a file gives neither (section 7.2) |
| Differential and linear properties | differences do not pass the tweak; equal-mask linear approximations do, and need about $2^{128}$ blocks of one file (section 7.3) |
| Related keys | the AES key is an output of a PRF; no two files have keys in a known relation (section 11.5) |
| Not a group, no complementation | nothing to guard against |
| Grover on AES-256, $2^{128}$ | needs a known pair of AES; within the format only after a tweak is used twice (section 7.4) |
| Table lookups in software | none: bitsliced or the instructions of the CPU (section 9) |

### 11.4 What the scheme needs from AES-256

- **In the deployed scheme**, that $E_k(y)\oplus y$ at a secret random $y$ looks random (section 3), and that the inversion of $y\mapsto E_k(y)\oplus y$ is as hard as for a random permutation, which keeps the tweaks hidden (section 7.1). Every known attack on AES needs inputs and outputs of AES, or many texts under one key with known differences, or texts under related keys, and the scheme provides none of them.
- **Behind a tweak used twice**, the full strength of AES-256 against a key search with known differences: $2^{256}$ work, $2^{128}$ Grover iterations (section 7.4), the level of the search for $K$. There is no further layer.
- **What AES-256 gives.** A key as long as $K$ and as one output of HMAC-SHA-256 (section 5), so that the one line of defence behind the tweak stands at the level of the scheme; speed where the CPU has AES instructions; long public study; and a standard that is in force.

### 11.5 The key expansion

[FIPS 197](#ref-fips-197) (section 5.2, Key Expansion) expands a key of $N_k$ words of 32 bits to one round key for every round and one more. For AES-256, $N_k = 8$:

| | AES-256 |
|---|---|
| Key | 256 bits, $N_k = 8$ |
| Rounds of the cipher | 14 |
| Round keys | 15 |
| Words of the expansion | 60; every eighth word goes through RotWord, SubWord and a round constant, and the word four after it through SubWord |
| Rounds of the key expansion | 7, with the round constants 01 to 40; the last one is cut short after one round key |
| Round keys made by a round of the expansion | two |

The first two round keys are the key itself, and after that one round of expansion serves two rounds of the cipher. Rijndael is designed to be cheap on the processors of the late 1990s, 8-bit smart cards among them, and its key expansion is one that such a card can compute on the fly ([Daemen and Rijmen](#ref-daemen-rijmen-2002), cited from memory). What is known to follow from it:

- The related-key attacks on the full AES-256 work through the slow spread of a difference in this key expansion: $2^{99.5}$ time and data under four related keys ([Biryukov and Khovratovich, 2009](#ref-biryukov-khovratovich-2009)), and with related keys up to 10 of the 14 rounds at a cost that can be carried out ([Biryukov, Dunkelman, Keller, Khovratovich and Shamir, 2010](#ref-biryukov-2010)).
- With one key the analytic attacks reach 9 of the 14 rounds ([Derbez, Fouque and Jean, 2013](#ref-derbez-2013)): five rounds are left.
- None of the related-key attacks applies to keys that are independent outputs of a PRF, which the AES key of every file is. With such keys AES-256 stands at its $2^{256}$, and the key expansion is no reason against it in this scheme.

The theory of key-length extension ([Gaži and Tessaro](#ref-gazi-tessaro-2012) and the work that follows it) caps every construction from a block cipher with a $\kappa$-bit key and an $n$-bit block at about $2^{\kappa+n}$ evaluations of the cipher, which tabulate it; this format claims nothing from AES beyond its own 256-bit key.

## 12. Summary of the attacks: work, data and memory

The level of the scheme with a key file is the first row. **Every row below it that costs less work needs data that the format does not make**: texts of one instance, $2^{64}$ or $2^{128}$ blocks of one file, $2^{128}$ tags under one MAC key, or a superposition oracle.

| Attack | Work | Data | Memory | Section |
|---|---|---|---|---|
| Search for $K$, key file | $2^{256}$ guesses of 9 SHA-256 compressions | one file | a few hundred bytes | 4, 5.6 |
| The same with Grover (Q1) | $2^{128}$ iterations | one file | a circuit for HMAC-SHA-256 | 4 |
| Search for a phrase | (guesses of the phrase) $\times$ ($6\cdot 2^{21}$ or $2^{21}$ Argon2 block compressions) | one file | **2 GiB for every guess in parallel** | 10 |
| Search for the AES key of a file alone | $2^{256}\times 2^{128} = 2^{384}$; $2^{192}$ Grover iterations | about 390 known blocks | negligible | 7.1 |
| Guessing a tag | $2^{256}$ tries | every try judged by the key holder's program | none | 6 |
| Generic forgeries and state recovery on HMAC-SHA-256 | $2^{128}$ to $2^{192}$ | **about $2^{128}$ tags under one MAC key**, on chosen messages; the format gives one tag per MAC key, on a message nobody chooses | up to the data, $2^{133}$ bytes | 6 |
| Differential, slide, integral, biclique on AES | — | **texts of one instance with known differences; the format gives one text per instance** | — | 7.2 |
| Equal-mask linear distinguisher on AES | a count | **about $2^{128}$ known blocks of one file, $2^{132}$ bytes** | a few counters | 7.3 |
| Equal AES inputs or ciphertext blocks within a file | a sort | **about $2^{64}$ blocks of one file, 256 EiB**; even then only an equation in unknown tweaks | the blocks, 256 EiB | 7.5 |
| A tweak used twice: AES-256 alone | $2^{256}$; $2^{128}$ Grover iterations | **two files of one key file with the same 128-bit salt: an even chance near $2^{64}$ files** | negligible | 7.4 |
| Grover meets Simon on one instance (Q2) | $2^{128}$ iterations | **superposition queries to one instance; files are classical, and every query has a fresh salt** | qubits of the circuit | 7.6 |
| Offline Simon (Q1) | a Grover search over the AES key, with Simon on the stored texts | **$2^{43}$ texts of one instance; the format gives one** | the texts | 7.6 |
| HMAC under superposition queries (Q2) | — | **about $2^{85}$ quantum queries to the keyed function** | quantum memory | 6 |

## 13. What is not covered

- **No proof and no review.** The figures are cost models and heuristic arguments. Under the PRF assumption the argument of section 3 is close to a reduction, but it is not written out in full and nobody else has checked it. A standard construction such as AES-256-GCM gives a reviewed level.
- **The PRF assumption.** Everything rests on HMAC-SHA-256 under a 32-byte key being a pseudorandom function. Section 6 lists what is known against it.
- **One layer.** Behind the tweak there is AES-256 and nothing else (section 7.3). The format enforces a fresh salt and IV; a fault in another implementation of the format that reused them would leave AES-256 alone.
- **Superposition queries.** The Q2 security of the scheme rests on never reusing an instance, not on a proven property of AES (section 7.7).
- **Side channels of the hardware.** The constant-time tests cover branches, memory addresses and timing differences that they can resolve, with the compilers and on the machines that run them. They do not cover power or electromagnetic measurements (section 6) or effects below the noise.
- **A host that reads memory.** Root, a debugger with the rights for it and hibernation can read what the program holds (section 9).
- **The phrase.** In phrase mode the limit is the entropy of the phrase and the person who chooses it (section 10). The quantum cost of a reversible Argon2 is not costed here.
- **Quantum memory.** Where an attack would need a quantum memory addressed by a quantum state, its cost is not stated (section 2.1).
- **More than about $2^{64}$ files under one key file.** Beyond that a repeated salt is expected (section 7.4). No realistic use comes near it.

## 14. Where the figures come from

**Derived.** The levels $2^{256}$ and $2^{128}$, $2^{384}$ and $2^{192}$ for the AES key alone, the data figures $2^{64}$ and $2^{128}$ blocks, $2^{128}$ tags, the probabilities of a repeated salt and of equal tags, and the 9 compressions of a guess follow from the sizes of the format and the code, by the arguments of the sections named. The figures for the attacks on HMAC and on AES are those of the papers cited, with $l = n = 256$ for HMAC-SHA-256.

**Counted from the code.** The compressions of SHA-256 and the AES calls of a file follow from [src/keys.cpp](src/keys.cpp), [src/groovychacha_cipher.cpp](src/groovychacha_cipher.cpp), [src/container.cpp](src/container.cpp) and [src/sha256.cpp](src/sha256.cpp). A file of $n$ blocks takes, to encrypt or to decrypt, $n$ AES-256 encryptions or decryptions with one key expansion, and

$$15 + 2\lceil n/2\rceil + \lceil (49 + 16n)/64\rceil$$

compressions of SHA-256: 10 for the keys, 2 for the key pads of the tweak key, 2 for each pair of blocks, and for the tag 2 for its key pads, one for the outer hash and $\lceil (49 + 16n)/64\rceil$ for header and ciphertext. That is 19 for the smallest file and 29 for the 10 blocks of [test/format-1.0.0/hello.bin](test/format-1.0.0/hello.bin).

**Tested.** The statements marked **(tested)** are checked by the tests of the suite, built and run locally with `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` on Linux x86-64, with the preset `arm64` for Linux arm64, cross-built and run under QEMU user mode or built on an arm64 machine, and with the preset `s390x` for the byte order of the format on a big-endian CPU (`tools/check_local.sh` runs all of them). The workflow `build.yml` runs them natively on GitHub's Linux and Windows runners for x86-64 and arm64 on every push, and the release workflow runs them again on the release binaries: static Linux binaries on `ubuntu-22.04` and `ubuntu-22.04-arm`, Windows binaries built with MSVC on `windows-2025-vs2026` and `windows-11-arm`. A test fails when its statement does not hold. [TESTING.md](TESTING.md) describes the tests.

| Check | Test |
|---|---|
| SHA-256 against FIPS 180-4 (the empty message, "abc", two blocks, one million times "a"); HMAC-SHA-256 against RFC 4231, test cases 2 and 6 | `primitives` |
| AES-256, both implementations, against FIPS 197 (C.3) and SP 800-38A (F.1.5); the S-box circuits on all 256 bytes; the portable code against the instructions of the CPU on random keys and blocks; decryption inverts encryption | `primitives` |
| The keys of the format, one block through AES, the tweaks of blocks 0 and 1 and of blocks 258 and 259, and three blocks in CBC, with fixed key bytes and salt, against stored answers | `primitives`; the answers come from an implementation that shares no code with the program (Python's `hmac` and `hashlib` and the AES of the `cryptography` library), which is not in the repository |
| A phrase gives the keys of a key file whose bytes are the output of Argon2 | `primitives` |
| BLAKE2b, Argon2i and Argon2id against RFC 9106 and the reference implementation; CRC-32 | `primitives` |
| Equal blocks, tweaks, key bits, diffusion (section 8); a fresh salt, IV and first block for every container | `primitives` |
| Containers cut short, with a changed byte, another magic, another key, KDF bytes that encryption does not write | `primitives`, `e2e`: error 13 |
| The files of [test/format-1.0.0/](test/format-1.0.0/): binary with the key file, e-mail form with an ASCII phrase, with a phrase outside ASCII, and with a phrase through Argon2id | `e2e`: they decrypt |
| The residue scan (section 9) | `e2e` |
| Error 7 for too little memory | `e2e`, native builds |
| No secret-dependent branch or address; no branch in `hex_digit`, no division in the canonical form of a phrase; timing | `ct_valgrind`, `ct_valgrind_detects_a_leak`, `ct_branches`, and with `GROOVYCHACHA_TIMING_TESTS=ON` `ct_timing` |
| The Unicode tables of the canonical form, pinned by a SHA-256 over them | `primitives`, `unicode_check` |
| Files made by the x86-64 build and by the arm64 build open in both | `test_e2e --interop-make` and `--interop-check` |

**Measured.** The times come from the build of the `ci` preset on one core of an Intel Core Ultra 7 265 (x86-64, AES-NI) under Linux, program 1.0.0, the median of three runs, with a key file unless said otherwise. The peak memory of a run with a phrase is 2.0 GiB.

| What | Time |
|---|---|
| 1 MiB, each way | 0.03 s |
| 16 MiB, each way, with the AES instructions of the CPU | 0.34 s, 49 MB/s |
| 16 MiB, with the portable AES code (`-DGROOVYCHACHA_HW_AES=OFF`) | 0.80 s to encrypt, 0.90 s to decrypt |
| Added by a phrase through Argon2i, the default | 7.6 s |
| Added by a phrase through Argon2id | 1.8 s |

## 15. References

The works that this document cites, with the sections that cite them. How far a statement taken from a work is checked against it is said in the section that cites it. The data of the papers are those of bibliographic records (Crossref, CiNii for Kuwakado and Morii, the publisher's page for Li, Liu, Wang, Dong and Sun), the ePrint numbers those of the IACR ePrint archive, and the RFCs those of the RFC Editor.

### 15.1 Papers and books

- <a id="ref-anand-2016"></a>Anand, Targhi, Tabia and Unruh. *Post-Quantum Security of the CBC, CFB, OFB, CTR, and XTS Modes of Operation.* PQCrypto 2016, pp. 44-63. [doi:10.1007/978-3-319-29360-8_4](https://doi.org/10.1007/978-3-319-29360-8_4). Sections 7 and 7.7.
- <a id="ref-bellare-2006"></a>Bellare. *New Proofs for NMAC and HMAC: Security Without Collision-Resistance.* CRYPTO 2006, pp. 602-619. [doi:10.1007/11818175_36](https://doi.org/10.1007/11818175_36). ePrint 2006/043. Section 6.
- <a id="ref-bhargavan-leurent-2016"></a>Bhargavan and Leurent. *On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN.* ACM CCS 2016, pp. 456-467. [doi:10.1145/2976749.2978423](https://doi.org/10.1145/2976749.2978423). The Sweet32 attack. Sections 2.1 and 7.5.
- <a id="ref-biryukov-2010"></a>Biryukov, Dunkelman, Keller, Khovratovich and Shamir. *Key Recovery Attacks of Practical Complexity on AES-256 Variants with up to 10 Rounds.* EUROCRYPT 2010, pp. 299-319. [doi:10.1007/978-3-642-13190-5_15](https://doi.org/10.1007/978-3-642-13190-5_15). Section 11.5.
- <a id="ref-biryukov-khovratovich-2009"></a>Biryukov and Khovratovich. *Related-Key Cryptanalysis of the Full AES-192 and AES-256.* ASIACRYPT 2009, pp. 1-18. [doi:10.1007/978-3-642-10366-7_1](https://doi.org/10.1007/978-3-642-10366-7_1). Sections 2.1, 11.2 and 11.5.
- <a id="ref-bogdanov-2011"></a>Bogdanov, Khovratovich and Rechberger. *Biclique Cryptanalysis of the Full AES.* ASIACRYPT 2011, pp. 344-371. [doi:10.1007/978-3-642-25385-0_19](https://doi.org/10.1007/978-3-642-25385-0_19). Sections 2.1, 7.3 and 11.2.
- <a id="ref-bonnetain-2019-offline"></a>Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki and Schrottenloher. *Quantum Attacks Without Superposition Queries: The Offline Simon's Algorithm.* ASIACRYPT 2019, pp. 552-583. [doi:10.1007/978-3-030-34578-5_20](https://doi.org/10.1007/978-3-030-34578-5_20). Sections 7 and 7.6.
- <a id="ref-boyar-peralta-2010"></a>Boyar and Peralta. *A New Combinational Logic Minimization Technique with Applications to Cryptology.* Experimental Algorithms, SEA 2010, pp. 178-189. [doi:10.1007/978-3-642-13193-6_16](https://doi.org/10.1007/978-3-642-13193-6_16). ePrint 2009/191. The circuits of the AES S-box. Section 11.1.
- <a id="ref-daemen-knudsen-rijmen-1997"></a>Daemen, Knudsen and Rijmen. *The Block Cipher Square.* Fast Software Encryption 1997, pp. 149-165. [doi:10.1007/BFb0052343](https://doi.org/10.1007/BFb0052343). Section 11.2.
- <a id="ref-daemen-rijmen-2002"></a>Daemen and Rijmen. *The Design of Rijndael: AES - The Advanced Encryption Standard.* Springer, 2002, ISBN 3-540-42580-2. [doi:10.1007/978-3-662-04722-4](https://doi.org/10.1007/978-3-662-04722-4). Sections 7.3, 11.1, 11.2 and 11.5.
- <a id="ref-derbez-2013"></a>Derbez, Fouque and Jean. *Improved Key Recovery Attacks on Reduced-Round AES in the Single-Key Setting.* EUROCRYPT 2013, pp. 371-387. [doi:10.1007/978-3-642-38348-9_23](https://doi.org/10.1007/978-3-642-38348-9_23). Sections 11.2 and 11.5.
- <a id="ref-dinur-leurent-2014"></a>Dinur and Leurent. *Improved Generic Attacks against Hash-Based MACs and HAIFA.* CRYPTO 2014, pp. 149-168. [doi:10.1007/978-3-662-44371-2_9](https://doi.org/10.1007/978-3-662-44371-2_9). ePrint 2014/441. Section 6.
- <a id="ref-ferguson-2000"></a>Ferguson, Kelsey, Lucks, Schneier, Stay, Wagner and Whiting. *Improved Cryptanalysis of Rijndael.* Fast Software Encryption 2000, pp. 213-230. [doi:10.1007/3-540-44706-7_15](https://doi.org/10.1007/3-540-44706-7_15). Section 11.2.
- <a id="ref-gazi-pietrzak-rybar-2014"></a>Gaži, Pietrzak and Rybár. *The Exact PRF-Security of NMAC and HMAC.* CRYPTO 2014, pp. 113-130. [doi:10.1007/978-3-662-44371-2_7](https://doi.org/10.1007/978-3-662-44371-2_7). ePrint 2014/578. Section 6.
- <a id="ref-gazi-tessaro-2012"></a>Gaži and Tessaro. *Efficient and Optimally Secure Key-Length Extension for Block Ciphers via Randomized Cascading.* EUROCRYPT 2012, pp. 63-80. [doi:10.1007/978-3-642-29011-4_6](https://doi.org/10.1007/978-3-642-29011-4_6). ePrint 2012/158. Section 11.5.
- <a id="ref-grassl-2016"></a>Grassl, Langenberg, Roetteler and Steinwandt. *Applying Grover's Algorithm to AES: Quantum Resource Estimates.* PQCrypto 2016, pp. 29-43. [doi:10.1007/978-3-319-29360-8_3](https://doi.org/10.1007/978-3-319-29360-8_3). Section 11.2.
- <a id="ref-grover-1996"></a>Grover. *A fast quantum mechanical algorithm for database search.* STOC '96, pp. 212-219. [doi:10.1145/237814.237866](https://doi.org/10.1145/237814.237866). Section 2.
- <a id="ref-guo-2014"></a>Guo, Peyrin, Sasaki and Wang. *Updates on Generic Attacks against HMAC and NMAC.* CRYPTO 2014, pp. 131-148. [doi:10.1007/978-3-662-44371-2_8](https://doi.org/10.1007/978-3-662-44371-2_8). Section 6.
- <a id="ref-hosoyamada-iwata-2021"></a>Hosoyamada and Iwata. *On Tight Quantum Security of HMAC and NMAC in the Quantum Random Oracle Model.* CRYPTO 2021, pp. 585-615. [doi:10.1007/978-3-030-84242-0_21](https://doi.org/10.1007/978-3-030-84242-0_21). ePrint 2021/774. Section 6.
- <a id="ref-hosoyamada-sasaki-2021"></a>Hosoyamada and Sasaki. *Quantum Collision Attacks on Reduced SHA-256 and SHA-512.* CRYPTO 2021, pp. 616-646. [doi:10.1007/978-3-030-84242-0_22](https://doi.org/10.1007/978-3-030-84242-0_22). ePrint 2021/292. Section 6.
- <a id="ref-jaques-rattew-2025"></a>Jaques and Rattew. *QRAM: A Survey and Critique.* Quantum 9, 2025, article 1922. [doi:10.22331/q-2025-12-02-1922](https://doi.org/10.22331/q-2025-12-02-1922). arXiv:2305.10310. Section 2.1.
- <a id="ref-jaques-schanck-2019"></a>Jaques and Schanck. *Quantum Cryptanalysis in the RAM Model: Claw-Finding Attacks on SIKE.* CRYPTO 2019, pp. 32-61. [doi:10.1007/978-3-030-26948-7_2](https://doi.org/10.1007/978-3-030-26948-7_2). ePrint 2019/103. Section 2.1.
- <a id="ref-kaplan-2016-period"></a>Kaplan, Leurent, Leverrier and Naya-Plasencia. *Breaking Symmetric Cryptosystems Using Quantum Period Finding.* CRYPTO 2016, pp. 207-237. [doi:10.1007/978-3-662-53008-5_8](https://doi.org/10.1007/978-3-662-53008-5_8). Sections 7 and 7.6.
- <a id="ref-kaplan-2016-linear"></a>Kaplan, Leurent, Leverrier and Naya-Plasencia. *Quantum Differential and Linear Cryptanalysis.* IACR Transactions on Symmetric Cryptology 2016(1), pp. 71-94. [doi:10.46586/tosc.v2016.i1.71-94](https://doi.org/10.46586/tosc.v2016.i1.71-94). Sections 2.1 and 7.
- <a id="ref-kasper-schwabe-2009"></a>Käsper and Schwabe. *Faster and Timing-Attack Resistant AES-GCM.* CHES 2009, pp. 1-17. [doi:10.1007/978-3-642-04138-9_1](https://doi.org/10.1007/978-3-642-04138-9_1). Section 11.1.
- <a id="ref-khovratovich-2012"></a>Khovratovich, Rechberger and Savelieva. *Bicliques for Preimages: Attacks on Skein-512 and the SHA-2 Family.* Fast Software Encryption 2012, pp. 244-263. [doi:10.1007/978-3-642-34047-5_15](https://doi.org/10.1007/978-3-642-34047-5_15). Section 6.
- <a id="ref-knuth-1998"></a>Knuth. *The Art of Computer Programming, Volume 3: Sorting and Searching.* Second edition, Addison-Wesley 1998. Algorithm 5.2.2M (merge exchange). Section 10.
- <a id="ref-kuwakado-morii-2012"></a>Kuwakado and Morii. *Security on the quantum-type Even-Mansour cipher.* International Symposium on Information Theory and its Applications, ISITA 2012, pp. 312-316. Sections 7 and 7.6.
- <a id="ref-leander-may-2017"></a>Leander and May. *Grover Meets Simon – Quantumly Attacking the FX-construction.* ASIACRYPT 2017, pp. 161-178. [doi:10.1007/978-3-319-70697-9_6](https://doi.org/10.1007/978-3-319-70697-9_6). Sections 7 and 7.6.
- <a id="ref-lecomte-2026"></a>Lecomte, Maillard, Moran, Renault and Smith. *Soft Analytical Side-Channel Attacks on SHA-2 and HMAC.* IACR Transactions on Cryptographic Hardware and Embedded Systems 2026(3), pp. 1205-1227. [doi:10.46586/tches.v2026.i3.1205-1227](https://doi.org/10.46586/tches.v2026.i3.1205-1227). ePrint 2026/2071. Section 6.
- <a id="ref-leurent-peyrin-wang-2013"></a>Leurent, Peyrin and Wang. *New Generic Attacks against Hash-Based MACs.* ASIACRYPT 2013, pp. 1-20. [doi:10.1007/978-3-642-42045-0_1](https://doi.org/10.1007/978-3-642-42045-0_1). ePrint 2014/406. Section 6.
- <a id="ref-li-liu-wang-2024"></a>Li, Liu and Wang. *New Records in Collision Attacks on SHA-2.* EUROCRYPT 2024, pp. 158-186. [doi:10.1007/978-3-031-58716-0_6](https://doi.org/10.1007/978-3-031-58716-0_6). ePrint 2024/349. Section 6.
- <a id="ref-li-2024-31"></a>Li, Liu, Wang, Dong and Sun. *The First Practical Collision for 31-Step SHA-256.* ASIACRYPT 2024. [doi:10.1007/978-981-96-0941-3_8](https://doi.org/10.1007/978-981-96-0941-3_8). Section 6.
- <a id="ref-osvik-2006"></a>Osvik, Shamir and Tromer. *Cache Attacks and Countermeasures: The Case of AES.* CT-RSA 2006, pp. 1-20. [doi:10.1007/11605805_1](https://doi.org/10.1007/11605805_1). Section 11.2.
- <a id="ref-peyrin-sasaki-wang-2012"></a>Peyrin, Sasaki and Wang. *Generic Related-Key Attacks for HMAC.* ASIACRYPT 2012, pp. 580-597. [doi:10.1007/978-3-642-34961-4_35](https://doi.org/10.1007/978-3-642-34961-4_35). ePrint 2012/684. Section 6.
- <a id="ref-preneel-van-oorschot-1995"></a>Preneel and van Oorschot. *MDx-MAC and Building Fast MACs from Hash Functions.* CRYPTO '95, pp. 1-14. [doi:10.1007/3-540-44750-4_1](https://doi.org/10.1007/3-540-44750-4_1). Sections 5.4 and 6.
- <a id="ref-rogaway-2004"></a>Rogaway. *Efficient Instantiations of Tweakable Blockciphers and Refinements to Modes OCB and PMAC.* ASIACRYPT 2004, pp. 16-31. [doi:10.1007/978-3-540-30539-2_2](https://doi.org/10.1007/978-3-540-30539-2_2). The XEX construction. Section 9.
- <a id="ref-shor-1997"></a>Shor. *Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer.* SIAM Journal on Computing 26(5), 1997, pp. 1484-1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Section 2.
- <a id="ref-simon-1997"></a>Simon. *On the Power of Quantum Computation.* SIAM Journal on Computing 26(5), 1997, pp. 1474-1483. [doi:10.1137/S0097539796298637](https://doi.org/10.1137/S0097539796298637). Sections 2, 7 and 7.6.
- <a id="ref-song-yun-2017"></a>Song and Yun. *Quantum Security of NMAC and Related Constructions.* CRYPTO 2017, pp. 283-309. [doi:10.1007/978-3-319-63715-0_10](https://doi.org/10.1007/978-3-319-63715-0_10). Section 6.
- <a id="ref-wernsdorf-2002"></a>Wernsdorf. *The Round Functions of RIJNDAEL Generate the Alternating Group.* Fast Software Encryption 2002, pp. 143-148. [doi:10.1007/3-540-45661-9_11](https://doi.org/10.1007/3-540-45661-9_11). Section 11.2.

### 15.2 Standards and specifications

- <a id="ref-fips-180-4"></a>FIPS PUB 180-4. *Secure Hash Standard (SHS).* National Institute of Standards and Technology, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). SHA-256. Sections 1, 5.6 and 6.
- <a id="ref-fips-197"></a>FIPS PUB 197. *Advanced Encryption Standard (AES).* National Institute of Standards and Technology, 2001; updated 2023, [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Sections 1, 11.1, 11.2 and 11.5.
- <a id="ref-ieee-1619"></a>IEEE Std 1619-2007. *IEEE Standard for Cryptographic Protection of Data on Block-Oriented Storage Devices.* [doi:10.1109/IEEESTD.2008.4493450](https://doi.org/10.1109/IEEESTD.2008.4493450). The XTS mode. Sections 7.7 and 9.
- <a id="ref-nist-pqc"></a>NIST. *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process.* 2016. The security categories. Sections 4, 5.2 and 11.2.
- <a id="ref-sp-800-38a"></a>NIST SP 800-38A. Dworkin. *Recommendation for Block Cipher Modes of Operation: Methods and Techniques.* 2001. [doi:10.6028/NIST.SP.800-38A](https://doi.org/10.6028/NIST.SP.800-38A). The AES test vectors. Section 11.1.
- <a id="ref-rfc-2104"></a>RFC 2104. Krawczyk, Bellare and Canetti. *HMAC: Keyed-Hashing for Message Authentication.* 1997. Sections 1, 5.3 and 5.6.
- <a id="ref-rfc-4231"></a>RFC 4231. Nystrom. *Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512.* 2005. Sections 5.5, 5.6 and 6.
- <a id="ref-rfc-9106"></a>RFC 9106. Biryukov, Dinu, Khovratovich and Josefsson. *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications.* 2021. Section 10.
- <a id="ref-unicode"></a>The Unicode Standard, Version 18.0.0, with Unicode Standard Annex #15, *Unicode Normalization Forms.* The Unicode Consortium. Section 10.

### 15.3 Statements without a named source

- <a id="ref-welch"></a>**Welch's t-test** (section 9). The statistic is that of Welch, *The Generalization of 'Student's' Problem when Several Different Population Variances are Involved*, Biometrika 34(1-2), 1947, pp. 28-35, [doi:10.1093/biomet/34.1-2.28](https://doi.org/10.1093/biomet/34.1-2.28). The timing test ([test/ct_timing.cpp](test/ct_timing.cpp)) follows the method of dudect: Reparaz, Balasch and Verbauwhede, *Dude, is my code constant time?*, DATE 2017, pp. 1697-1702, [doi:10.23919/DATE.2017.7927267](https://doi.org/10.23919/DATE.2017.7927267). Both are known here by their bibliographic records. The limit of $|t| = 10$ is the one set in the test program.
- **The equal-mask correlations of AES-256** (section 7.3). The figure of $2^{-128}$ for the expected square of the correlation of a fixed approximation is that of a random permutation of 128 bits; that AES-256 under one key behaves so for the approximations with equal masks is an assumption, not a result of a paper.
- **The 390 known blocks** (sections 7.1 and 12) follow from the fraction $1 - 1/e$ of the values that a random function takes: $(1-1/e)^{b} < 2^{-256}$ needs $b\approx 387$.
