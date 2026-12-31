# The scheme and its attackers {#ch:attackers}

[]{#sec:an-lead}GroovyChaCha reads four file formats, GroovyChaCha 1.4.0, GroovyChaCha 1.3.0, GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0, and writes format 1.4.0 alone. Formats 1.2.0 and 1.0.0, *the formats of 256 bits*, are one ChaCha20 layer on a 256-bit block, with a secret 256-bit tweak for every block that is the ChaCha20 key of that block, a random salt and nonce for every file, and keys, tweaks and tag from HMAC-SHA-256 under a 256-bit key $K$. They differ in the name in their labels, in their magic and in the message of a tweak, which in format 1.2.0 also holds the salt of the file. Format 1.3.0 has a 512-bit key $K$ and HMAC-SHA-512, and every block of 64 bytes is the XOR of three whole ChaCha20 keystream blocks under three 256-bit keys of its own, with three random nonces for every file that enter its tweak key as well (@sec:an-1). Format 1.4.0 is format 1.3.0 with one triple of keys for every *segment* of $2^n$ blocks in the place of one for every block, with $n$ a byte of the header that the three *levels* `max`, `high` and `medium` set to 0, 5 and 8 (@sec:an-1). In every format a phrase gives $K$ through Argon2. This part of the book is the analysis of all four. Where it says "the format" without a name, or "both formats", what it says holds for the formats of 256 bits, and where these two differ it names each; format 1.3.0 has [@sec:an-3-4; @sec:an-5-7; @sec:an-7-7] of its own, format 1.4.0 [@sec:an-3-5; @sec:an-7-8], and the other sections name them where they differ. It says what the format gives an attacker, what each attack on it costs, why the hash function of the formats of 256 bits is SHA-256 and that of formats 1.3.0 and 1.4.0 SHA-512 (@sec:an-5), and what is known about ChaCha20 and what the formats need from it (@sec:an-10). Everything refers to the code in `src/`: the cipher is `src/groovychacha_cipher.cpp`, ChaCha20 `src/chacha20.cpp`, the derivation of the keys `src/keys.cpp`, the container `src/container.cpp`, SHA-256 with HMAC `src/sha256.cpp` and SHA-512 with HMAC `src/sha512.cpp`. Items marked **(tested)** are checked by a test of the suite (@sec:an-13). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of @sec:an-2. **An attack is costed in three things, work, data and memory, and only the first of them is a number of operations** (@sec:an-2-1). The document works out no cryptanalysis of its own: what it says of ChaCha20, of HMAC-SHA-256, of HMAC-SHA-512 and of Argon2 is what is published, with the source named, and the rest is counting from the sizes of the format. @Sec:an-3-1 reduces the confidentiality and the integrity of a file to two assumptions, one on HMAC-SHA-256 and one on ChaCha20, and @sec:an-3-2 gives a bound for each format without a factor of the number of keys, with the permutation of ChaCha20 taken as a random permutation; with the salt in the message of every tweak, the bound of format 1.2.0 is the closer of the two to the count of a key search. @Sec:an-3-3 takes HMAC-SHA-256 as a keyed random function as well and bounds the files of both formats of any number of key files: for format 1.2.0 about $2^{256}$ evaluations of the primitives up to $2^{44}$ files in all, and $2^{254.9}$ for $2^{64}$; for format 1.0.0 about $2^{255}$ up to $2^{44}$ files. @Sec:an-3-4 is the argument of format 1.3.0, with a reduction like that of @sec:an-3-1 and a bound like that of @sec:an-3-3. With HMAC-SHA-512 as a keyed random function, the terms of that bound for the evaluations of HMAC-SHA-512 reach 1 at about $2^{512}$. Its term for the calls of the permutation of ChaCha20 reaches 1 at about $2^{257.3}$, and that term counts an event of the derivation and not an attack: about $2^{256}$ triples of keys fit every block (@sec:an-7-7). @Sec:an-3-5 carries both to format 1.4.0, whose bounds have the same terms. There two known blocks of a segment fix its three keys from $n = 1$ on: a meet-in-the-middle finds them with about $2^{512}$ operations and $2^{256}$ keystream blocks of memory, the level of the search for $K$, and its $2^{258.6}$ calls of the permutation reach the term of the calls (@sec:an-7-8). Claims about the cost of an attack are heuristic arguments about a construction that nobody else has reviewed.

## The scheme {#sec:an-1}

The formats of 256 bits come first, format 1.3.0 after them, and format 1.4.0 last. In the formats of 256 bits $K$ is 256 bits: the four keys of 16 hexadecimal digits of a key file, or 32 bytes of the output of Argon2 for a phrase (@sec:an-9). With $\mathrm{H}_X$ for HMAC-SHA-256 ([RFC 2104](#ref-rfc-2104), [FIPS 180-4](#ref-fips-180-4)) under the key $X$, the 16-byte salt from the header of the file, and N for the name of the format, `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`, the keys of a file are

$$K_{tw} = \mathrm{H}_K\big(\text{"N tweak"}\,\|\,\text{salt}\big),\qquad
K_{mac} = \mathrm{H}_K\big(\text{"N mac"}\,\|\,\text{salt}\big),$$

$$\lambda = \mathrm{H}_K\big(\text{"N pad"}\,\|\,\text{salt}\big)_{0}:$$

the tweak key $K_{tw}$ and the MAC key $K_{mac}$ are 32 bytes each, a whole output, and the mask $\lambda$ of the length byte of the padding is the first byte of its output. The tweak of block $i$ is one whole output under the tweak key:

$$\begin{aligned}T_i &= \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.2.0 block"}\,\|\,\text{salt}\,\|\,i\big)&&\text{(format 1.2.0)},\\
T_i &= \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.0.0 block"}\,\|\,i\big)&&\text{(format 1.0.0)},\end{aligned}$$

with $i$ as 8 bytes, most significant first, and the first block as number 0. The message of a tweak is 48 bytes in format 1.2.0 and 32 bytes in format 1.0.0. Let $\mathrm{C}(k, j, \nu)$ be the 64 bytes that the block function of ChaCha20 ([RFC 8439](#ref-rfc-8439), section 2.3) gives for the 256-bit key $k$, the 32-bit block counter $j$ and the 96-bit nonce $\nu$, and $\mathrm{G}$ its first 32 bytes. For the padded plaintext blocks $m_0,\dots,m_{n-1}$ of 32 bytes and the nonce $\nu$ of the header:

$$z_i = \mathrm{G}(T_i,\; i \bmod 2^{32},\; \nu),\qquad c_i = m_i\oplus z_i .$$

Decryption is the same operation, $m_i = c_i\oplus z_i$. Block $i$ is the ChaCha20 encryption of RFC 8439, section 2.4, of the 32-byte message $m_i$ under the key $T_i$ with the nonce $\nu$ and the initial counter $i \bmod 2^{32}$. There is no cipher key of the file and no chaining: the tweak is the key, and every block is encrypted by a ChaCha20 instance of its own.

A file is `magic | log2 m, t, p, v | salt | nonce | c_0 ... c_(n-1) | tag`: the header of 36 bytes (the magic `47 43 01 20`, that is `G`, `C`, 1, 0x20, for format 1.2.0, and `47 43 01 00` for format 1.0.0; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant, 0 Argon2id and 1 Argon2i; a salt of 16 bytes; a nonce of 12 bytes), the $n\ge 1$ blocks, and

$$\text{tag} = \mathrm{H}_{K_{mac}}(\text{header}\,\|\,c_0\,\|\cdots\|\,c_{n-1}),$$

32 bytes. Salt and nonce are drawn from the system random generator inside the sealing routine (`seal`) on every encryption. No interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero salt or nonce. The padding adds 1 to 32 bytes (@sec:an-8), so a message of $b$ bytes gives a file of $36 + 32(\lfloor b/32\rfloor + 1) + 32$ bytes, and the smallest file has 100.

Key material by mode:

| | Key file | Phrase |
|---|---|---|
| $K$ | the 32 bytes of the four keys | 32 bytes of the output of Argon2 over the phrase and the salt |
| $K_{tw}$, $K_{mac}$, $\lambda$ | HMAC-SHA-256 under $K$, as above | the same |
| Salt | input to every key under $K$ | input to Argon2 and to every key under $K$ |
| Varies per file | the salt, hence every key of the file and every tweak, and the nonce | the salt, hence $K$ and everything derived from it, and the nonce |

The labels of a format share the prefix of its name and differ in the word after it (`tweak`, `mac`, `pad` under $K$; `block` under $K_{tw}$), so every key and every tweak is a domain-separated output of a PRF. $K$ keys HMAC and nothing else: ChaCha20 gets an output of HMAC under the tweak key, never bytes of $K$.

The formats of 256 bits side by side; everything not in the table is the same in both:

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

**Format 1.3.0.** $K$ is 512 bits: the eight keys of 16 hexadecimal digits of a key file, or 64 bytes of the output of Argon2 for a phrase (@sec:an-9). With $\mathrm{H}_X$ for HMAC-SHA-512 ([RFC 2104](#ref-rfc-2104), [FIPS 180-4](#ref-fips-180-4)) under the key $X$, the 32-byte salt and the three 12-byte nonces $\nu_A$, $\nu_B$, $\nu_C$ from the header, the keys of a file are

$$K_{tw} = \mathrm{H}_K\big(\text{"GroovyChaCha 1.3.0 tweak"}\,\|\,\text{salt}\,\|\,\nu_A\,\|\,\nu_B\,\|\,\nu_C\big),$$

$$\begin{aligned}K_{mac} &= \mathrm{H}_K\big(\text{"GroovyChaCha 1.3.0 mac"}\,\|\,\text{salt}\big),\\
\lambda &= \mathrm{H}_K\big(\text{"GroovyChaCha 1.3.0 pad"}\,\|\,\text{salt}\big)_{0}:\end{aligned}$$

the tweak key and the MAC key are 64 bytes each, a whole output, and the mask $\lambda$ is the first byte of its output. The tweak key takes the nonces as well as the salt, so two files with one salt still have tweak keys of their own. The keys of block $j$, with $j$ as 8 bytes, most significant first, and the first block as number 0, are

$$T_j^A\,\|\,T_j^B = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.3.0 block AB"}\,\|\,\text{salt}\,\|\,j\big),$$

$$U_k = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.3.0 block C"}\,\|\,\text{salt}\,\|\,k\big),\qquad
T_{2k}^C\,\|\,T_{2k+1}^C = U_k,$$

with $k = \lfloor j/2\rfloor$ as 8 bytes, most significant first. Keys A and B of a block are the two halves of one output, and key C is half of an output that serves two blocks, so every output bit is a key bit of one block. For the padded plaintext blocks $m_0,\dots,m_{n-1}$ of 64 bytes:

$$\begin{aligned}z_j &= \mathrm{C}\big(T_j^A,\; j \bmod 2^{32},\; \nu_A\big)\oplus
\mathrm{C}\big(T_j^B,\; j \bmod 2^{32},\; \nu_B\big)\oplus
\mathrm{C}\big(T_j^C,\; j \bmod 2^{32},\; \nu_C\big),\\
c_j &= m_j\oplus z_j .\end{aligned}$$

Decryption is the same operation. Every block has three ChaCha20 keys of its own, and each of them makes one whole keystream block at one input. A file is `magic | log2 m, t, p, v | salt | nonce A | nonce B | nonce C | c_0 ... c_(n-1) | tag`. Its header has 76 bytes: the magic `47 43 01 30`, the four KDF bytes as in the formats of 256 bits, a salt of 32 bytes and three nonces of 12 bytes. Then come the $n\ge 1$ blocks and a tag of 64 bytes, $\mathrm{H}_{K_{mac}}(\text{header}\,\|\,c_0\,\|\cdots\|\,c_{n-1})$. `seal` draws the salt and the three nonces before the keys are derived, since the tweak key takes the nonces. It stops with error 14 if the salt or a nonce is all zero or two nonces are equal. The padding adds 1 to 64 bytes (@sec:an-8), so a message of $b$ bytes gives a file of $76 + 64(\lfloor b/64\rfloor + 1) + 64$ bytes, and the smallest file has 204. A key file of format 1.3.0 has eight keys, and one of the formats of 256 bits four. A key file that does not fit the format is error 5 before any key is used (@sec:an-8-1).

| | Format 1.3.0 | Formats 1.2.0 and 1.0.0 |
|---|---|---|
| $K$ | 512 bits: eight keys, or 64 bytes of the output of Argon2 | 256 bits: four keys, or 32 bytes |
| Hash | HMAC-SHA-512 | HMAC-SHA-256 |
| Salt | 32 bytes | 16 bytes |
| Nonces | three, one for each stream, all different | one |
| Tweak key | from $K$, the salt and the three nonces | from $K$ and the salt |
| Keys of a block | three of 256 bits: A and B from one output, C from half an output | one tweak of 256 bits |
| Block | 64 bytes: the XOR of three whole keystream blocks | 32 bytes: the first half of one keystream block |
| Padding | 1 to 64 bytes | 1 to 32 bytes |
| Header, tag | 76 and 64 bytes | 36 and 32 bytes |
| Smallest file | 204 bytes | 100 bytes |
| HMAC for the keys of 64 bytes of data | 1.5 outputs: 3 compressions of SHA-512 | 2 outputs: 4 compressions of SHA-256 |

The labels of format 1.3.0 share the prefix of its name and differ in the word after it, as those of the formats of 256 bits do: `tweak`, `mac` and `pad` under $K$, `block AB` and `block C` under the tweak key. Every message under HMAC-SHA-512 fits one block of SHA-512 with its padding, which leaves room for 111 bytes: 92 bytes for the tweak key, 54 for the MAC key and the mask, 67 for keys A and B and 66 for key C. So every HMAC takes two compressions once the pads of its key are computed. ChaCha20 itself, the KDF bytes and the two sets of them that are accepted, the phrase rules and the e-mail encoding are those of the formats of 256 bits. Block $j$ of format 1.3.0:

```mermaid
flowchart LR
    S["salt"] --> HAB["HMAC-SHA-512<br/>under K_tw<br/>(block AB)"]
    J["block number j"] --> HAB
    S --> HC["HMAC-SHA-512<br/>under K_tw<br/>(block C)"]
    P["pair number<br/>k = floor(j / 2)"] --> HC
    HAB -- "first 32 B" --> TA["T_j^A (32 B)"]
    HAB -- "last 32 B" --> TB["T_j^B (32 B)"]
    HC -- "first 32 B if j is even,<br/>last 32 B if j is odd" --> TC["T_j^C (32 B)"]
    TA -- "key" --> LA["ChaCha20<br/>block function"]
    TB -- "key" --> LB["ChaCha20<br/>block function"]
    TC -- "key" --> LC["ChaCha20<br/>block function"]
    NA["nonce A,<br/>counter j mod 2^32"] --> LA
    NB["nonce B,<br/>counter j mod 2^32"] --> LB
    NC["nonce C,<br/>counter j mod 2^32"] --> LC
    LA -- "64 B" --> X(("XOR"))
    LB -- "64 B" --> X
    LC -- "64 B" --> X
    M["m_j (64 B)"] --> X
    X --> CJ["c_j (64 B)"]
```

$K_{tw}$ is the tweak key of the file, made from $K$, the salt and the three nonces.

**Format 1.4.0.** Format 1.4.0 is format 1.3.0 with one triple of keys for every *segment* of $2^n$ blocks, where format 1.3.0 has one for every block. $K$, the salt, the three nonces, the MAC key, the mask $\lambda$, the padding and the tag are those of format 1.3.0, with the name `GroovyChaCha 1.4.0` in the labels. $n$ is one byte of the header, from 0 to 16. The program writes 0, 5 or 8, the *levels* `max`, `high` and `medium`, and reads any $n$ from 0 to 16; decryption takes $n$ from the header. With $n$ as one byte, the tweak key of a file is

$$K_{tw} = \mathrm{H}_K\big(\text{"GroovyChaCha 1.4.0 tweak"}\,\|\,n\,\|\,\text{salt}\,\|\,\nu_A\,\|\,\nu_B\,\|\,\nu_C\big),$$

and $K_{mac}$ and $\lambda$ are those of format 1.3.0 with the name 1.4.0. Block $j$ lies in segment $s = \lfloor j/2^n\rfloor$. The keys of segment $s$, with $s$ and $k$ as 8 bytes, most significant first, are

$$T_s^A\,\|\,T_s^B = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.4.0 segment AB"}\,\|\,\text{salt}\,\|\,s\big),$$

$$U_k = \mathrm{H}_{K_{tw}}\big(\text{"GroovyChaCha 1.4.0 segment C"}\,\|\,\text{salt}\,\|\,k\big),\qquad
T_{2k}^C\,\|\,T_{2k+1}^C = U_k ,$$

so key C of a segment is half of an output that serves the two segments of a pair, as key C of a block is in format 1.3.0. For the $N$ padded plaintext blocks $m_0,\dots,m_{N-1}$ of 64 bytes, with $s = \lfloor j/2^n\rfloor$:

$$\begin{aligned}z_j &= \mathrm{C}\big(T_s^A,\; j \bmod 2^{32},\; \nu_A\big)\oplus
\mathrm{C}\big(T_s^B,\; j \bmod 2^{32},\; \nu_B\big)\oplus
\mathrm{C}\big(T_s^C,\; j \bmod 2^{32},\; \nu_C\big),\\
c_j &= m_j\oplus z_j .\end{aligned}$$

Decryption is the same operation. Within a segment each stream is ChaCha20 in its standard use: one key and one nonce, at counters that follow each other. $2^n$ divides $2^{32}$, so a segment never crosses the wrap of the counter, and no key meets one counter twice. At $n = 0$ a segment is one block, and the keys are those of format 1.3.0 with the labels of format 1.4.0 and $n$ in the message of the tweak key. A file is `magic | log2 m, t, p, v | n | salt | nonce A | nonce B | nonce C | c_0 ... c_(N-1) | tag`. Its header has 77 bytes: the magic `47 43 01 40`, the four KDF bytes, the byte $n$, a salt of 32 bytes and three nonces of 12 bytes. Then come the $N\ge 1$ blocks and a tag of 64 bytes over the header and the blocks, so the tag covers $n$. `unseal` refuses a file with $n$ above 16 with error 13, with the checks of the magic, the size and the KDF bytes, before any key is derived. A message of $b$ bytes gives a file of $77 + 64(\lfloor b/64\rfloor + 1) + 64$ bytes, and the smallest file has 205. A key file of format 1.4.0 has eight keys, as one of format 1.3.0.

| Level | $n$ | Blocks of a segment | Data of a segment |
|---|---|---|---|
| `max` | 0 | 1 | 64 bytes |
| `high` | 5 | 32 | 2 KiB |
| `medium`, the default | 8 | 256 | 16 KiB |
| no level: read only | up to 16 | up to 65536 | up to 4 MiB |

| | Format 1.4.0 | Format 1.3.0 |
|---|---|---|
| Keys of the streams | one triple for every segment of $2^n$ blocks | one triple for every block |
| Tweak key | from $K$, $n$, the salt and the three nonces | from $K$, the salt and the three nonces |
| Labels under the tweak key | `segment AB` and `segment C` | `block AB` and `block C` |
| Header | 77 bytes: $n$ at offset 8, the salt at offset 9 | 76 bytes: the salt at offset 8 |
| Smallest file | 205 bytes | 204 bytes |
| HMAC for the keys of 64 bytes of data | 3 compressions of SHA-512 for every segment, $3/2^n$ for a block | 3 compressions of SHA-512 |
| Written by the program | yes, the only format it writes | no: read only |

The messages under HMAC-SHA-512 have 93 bytes for the tweak key, 54 for the MAC key and the mask, 69 for keys A and B and 68 for key C, and each fits one block of SHA-512 with its padding. ChaCha20 itself, the KDF bytes, the phrase rules and the e-mail encoding are those of the other formats. Block $j$ of format 1.4.0:

```mermaid
flowchart LR
    S["salt"] --> HAB["HMAC-SHA-512<br/>under K_tw<br/>(segment AB)"]
    J["block number j"] --> SG["segment<br/>s = floor(j / 2^n)"]
    SG --> HAB
    S --> HC
    SG --> P["pair number<br/>k = floor(s / 2)"]
    P --> HC["HMAC-SHA-512<br/>under K_tw<br/>(segment C)"]
    HAB -- "first 32 B" --> TA["T_s^A (32 B)"]
    HAB -- "last 32 B" --> TB["T_s^B (32 B)"]
    HC -- "first 32 B if s is even,<br/>last 32 B if s is odd" --> TC["T_s^C (32 B)"]
```
```mermaid
flowchart LR
    TA["T_s^A (32 B)"] -- "key" --> LA["ChaCha20<br/>block function"]
    TB["T_s^B (32 B)"] -- "key" --> LB["ChaCha20<br/>block function"]
    TC["T_s^C (32 B)"] -- "key" --> LC["ChaCha20<br/>block function"]
    NA["nonce A,<br/>counter j mod 2^32"] --> LA
    NB["nonce B,<br/>counter j mod 2^32"] --> LB
    NC["nonce C,<br/>counter j mod 2^32"] --> LC
    LA -- "64 B" --> X(("XOR"))
    LB -- "64 B" --> X
    LC -- "64 B" --> X
    M["m_j (64 B)"] --> X
    X --> CJ["c_j (64 B)"]
```

$K_{tw}$ is the tweak key of the file, made from $K$, $n$, the salt and the three nonces. The keys of a segment serve its $2^n$ blocks, and the blocks differ in the counter.

## Attacker models {#sec:an-2}

Three settings are used throughout:

- **Classical.** The attacker has classical computation and, at most, classical access to an encryption oracle.
- **Q1.** The attacker has a quantum computer but only classical access to the encryption. This fits stored files: the data must be collected classically and cannot be amplified afterwards; only the attacker's own computation gets a quantum speed-up.
- **Q2.** The attacker can query the encryption in superposition. This is not realistic for file encryption, but it is the model in which the exponential quantum speed-ups ([Simon's algorithm](#ref-simon-1997)) are known, so it is included to show which structures would be exposed if such an oracle existed (@sec:an-7-6).

[Shor's algorithm](#ref-shor-1997) does not apply: the scheme is purely symmetric, and how keys are exchanged is outside this analysis. [Grover's algorithm](#ref-grover-1996) finds a $k$-bit key in about $2^{k/2}$ iterations, each running the whole test in superposition; it parallelises poorly, $S$ machines giving only a factor $\sqrt S$. Two further terms are used: an **instance** is ChaCha20 under the key $T_i$ of one block; the **deployed scheme** is the file format, with the tweak and a fresh salt and nonce for every encryption.

### What an attack costs: work, data and memory {#sec:an-2-1}

**An attack has three costs, and more machines buy only two of them.** A level such as $2^{256}$ is a figure of work. Whether an attack can be mounted at all is decided as often by the other two, and this book gives all three for every attack (the table of @sec:an-11 has them side by side).

| Cost | What it is | Who supplies it | What more machines give |
|---|---|---|---|
| **Work** | evaluations of the ChaCha20 block function or of SHA-256 or SHA-512 that the attacker makes himself | the attacker | more work: it is spread over as many machines and as much time as he has |
| **Data** | texts encrypted under the key that is attacked; for the attacks on ChaCha20, keystream of one instance. Chosen texts are texts that the key holder encrypts at the attacker's choice | the key holder's machine, text by text, at its own speed | **nothing**: no machine of the attacker makes one text |
| **Memory** | what has to be kept while the attack runs: the texts of a count, a table | the attacker | more memory, but all of it has to exist at one time and stay within reach of the computation |

**Key search costs work and nothing else.** A guess of $K$ is tested on the tag of one file: 9 compressions of SHA-256 for the smallest file (@sec:an-5-6) and a few hundred bytes of memory. For a cipher without a shortcut it is the cheapest attack, which is why the level of a cipher is given as a number of operations. For the formats of 256 bits it is $2^{256}$ guesses, or $2^{128}$ Grover iterations (@sec:an-4). For formats 1.3.0 and 1.4.0 a guess takes 9 compressions of SHA-512 (@sec:an-5-7), and the search $2^{512}$ guesses, or $2^{256}$ Grover iterations.

**Every other attack in this book is limited by data.** The differential-linear attacks on reduced-round ChaCha and the collision attacks on HMAC compare many texts of one instance or of one MAC key. The format gives an instance half a keystream block and a MAC key one tag ([@sec:an-3; @sec:an-6; @sec:an-7]); format 1.3.0 gives an instance one keystream block, which a file shows only XORed with two others (@sec:an-7-7), and format 1.4.0 $2^n$ blocks at counters that follow each other, at most 256 in a file that the program writes, each shown only XORed with two others (@sec:an-7-8). In the deployed scheme the data of these attacks is not costly. **It does not exist, and no amount of work makes it.**

**Data comes at the speed of the key holder's machine.** A year has $2^{24.9}$ seconds. The program encrypts 41 MB/s on one core in the formats of 256 bits (@sec:an-13), which is about $1.3$ million blocks of 32 bytes a second, or about $2^{45.2}$ blocks in a year. In format 1.3.0 it encrypts about 37 MB/s, about 585,000 blocks of 64 bytes a second, or about $2^{44.1}$ blocks in a year. In format 1.4.0 it encrypts about 212 MB/s at `medium`, 195 MB/s at `high` and 48 MB/s at `max`: about 3.3 million, 3.0 million and 758,000 blocks of 64 bytes a second, or about $2^{46.6}$, $2^{46.5}$ and $2^{44.4}$ blocks in a year:

| What is made | Rate | Whose machine |
|---|---|---|
| guesses of $K$ | 9 SHA-256 compressions each; 9 SHA-512 compressions in formats 1.3.0 and 1.4.0 | the attacker's, and he may have any number of them |
| blocks of a file | about $2^{45.2}$ a year on one core; $2^{44.1}$ in format 1.3.0; $2^{46.6}$ in format 1.4.0 at `medium` | the key holder's, and it is the only one |
| $2^{128}$ blocks of one file, $2^{133}$ bytes, the birthday bound of the 256-bit tweaks (@sec:an-7-5) | about $2^{82.8}$ years of one core | the key holder's |

The attacker multiplies the first row by the machines he has, and nobody multiplies the others. A file is read into memory as a whole (@sec:an-8), so a file of one key holder holds what that machine's RAM holds.

**Memory is the data, kept.** A count over pairs of texts finds its pairs by sorting the texts on what must be equal. Every text is held until the count is done, so the memory of such an attack is its data. A collision search among $2^{128}$ tags of 32 bytes holds $2^{133}$ bytes.

**Where data has decided.**

- *A keystream used twice.* Two texts XORed with the same keystream show the XOR of the two texts, whatever the length of the key: the work is one XOR, and the data, two texts under one key and one input, is everything. In this format that data needs two files of one key file with the same salt and the same nonce (@sec:an-7-4), and in formats 1.3.0 and 1.4.0 with the same salt and the same three nonces ([@sec:an-7-7; @sec:an-7-8]).
- *Reduced-round ChaCha.* The published key recoveries on 7 of the 20 rounds of ChaCha take between $2^{248}$ and $2^{142}$ computations, and between $2^{27}$ and $2^{128}$ keystream blocks under one key, at inputs that the attacker chooses in pairs with a fixed difference (@sec:an-10-2). There the data is what decides: in this format a ChaCha20 key makes the first half of one keystream block, at one input that nobody chooses ([@sec:an-7-1; @sec:an-7-2]). In format 1.3.0 a key makes one whole keystream block at one such input, and a file shows it only XORed with two others (@sec:an-7-7). In format 1.4.0 a key makes $2^n$ blocks at counters that follow each other, 256 at `medium`, at least $2^{19}$ times fewer than the attacks use, each shown only XORed with two others (@sec:an-7-8).

**A quantum computer lowers the work and not the data.**

- *Work.* Grover's algorithm takes the square root of a search, with the iterations one after another.
- *Data.* The texts are classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. An attack that tests $2^g$ guesses against $D$ texts takes about $2^{g/2}$ Grover iterations, and $D$ stays $D$. The square root is taken of the guessing and not of the data ([Kaplan et al.](#ref-kaplan-2016-linear): with classical data only the guessing of the key gains). This is the model Q1.
- *Superposition queries.* In the model Q2 the number of queries does fall: to about its square root for differential and linear distinguishers ([Kaplan et al.](#ref-kaplan-2016-linear)). A query of this kind needs the key holder's machine to encrypt a superposition, and a stored file is not such a machine.
- *Memory.* To search stored texts or a table in superposition, a quantum computer needs a memory that it addresses with a quantum state (QRAM). [Jaques and Rattew](#ref-jaques-rattew-2025) survey the proposals and conclude that cheap QRAM that scales is unlikely with the proposals that exist, though not proven impossible; [Jaques and Schanck](#ref-jaques-schanck-2019) give cost models that count the memory of a quantum computation. Both are known here from their abstracts.
- *In this book.* No level that is stated for the scheme depends on whether such a memory can be built: Grover on $K$ needs one file and no memory to speak of.

**How this book counts.** Every attack is listed with its work, its data and its memory. The level of the scheme is the cheapest attack of all, which is the key search, and a data figure does not raise it. In format 1.3.0 a search for a triple of keys that fits a block costs less work than the key search and gives no key (@sec:an-7-7). In format 1.4.0 from $n = 1$ on, two known blocks of a segment fix its triple, and the search for it costs about the work of the key search (@sec:an-7-8). A data figure says which attacks the format excludes, and what would be left to an attacker if a salt were ever used twice (@sec:an-7-4). The data figures are those of the cheapest attacks known here. They are not lower bounds.
