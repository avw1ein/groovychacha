# The scheme in pictures {#ch:pictures}

[]{#sec:vi-lead}GroovyChaCha writes and reads file format GroovyChaCha 1.4.0. Its blocks of 64 bytes are each XORed with three whole ChaCha20 keystream blocks, one of each of three streams A, B and C with nonces of their own. The blocks of a segment of $2^n$ blocks share three keys, one for each stream, and every key comes from a key of 512 bits through HMAC-SHA-512. $n$ is a byte of the header: 8 at the level `medium`, 256 blocks to a segment, 2 at `high`, 4 blocks, and 0 at `max`, one block. The format is frozen: a change to it needs a new format name and magic.

This chapter draws the way from the key file or the phrase to the keys, and what happens to a single block on its way from plaintext to ciphertext. It shows *where* every byte comes from and *where* it goes; the reasons why the construction is built this way are in @part:security, and the code that does it is described in @part:implementation. All labels, sizes and offsets are read from `src/groovychacha_cipher.cpp`, `src/keys.cpp`, `src/container.cpp`, `src/armor.cpp`, `src/sha512.cpp` and `src/chacha20.cpp`.

In one line, for block number $j$, in segment $s = \lfloor j/2^n \rfloor$, with $k = \lfloor s/2 \rfloor$:

```
c_j  =  m_j  ⊕  ChaCha20( T_s^A, j mod 2^32, nonce A )
             ⊕  ChaCha20( T_s^B, j mod 2^32, nonce B )
             ⊕  ChaCha20( T_s^C, j mod 2^32, nonce C )

T_s^A ‖ T_s^B  =  HMAC-SHA-512_Ktw( "GroovyChaCha 1.4.0 segment AB" ‖ salt ‖ s )
U_k            =  HMAC-SHA-512_Ktw( "GroovyChaCha 1.4.0 segment C" ‖ salt ‖ k )
T_s^C          =  the first 32 bytes of U_k for an even s, the last 32 for an odd s
K_tw           =  HMAC-SHA-512_K( "GroovyChaCha 1.4.0 tweak" ‖ n ‖ salt
                                  ‖ nonce A ‖ nonce B ‖ nonce C )
```

Everything below unpacks these lines.

## Vocabulary and glyphs {#sec:vi-0}

| Term | Meaning in this chapter |
|---|---|
| **block** | 64 bytes = 512 bits, the unit the cipher works on; block $j$ is bytes $64j$ to $64j + 63$ of the padded message, the first being number 0 |
| **word** | 4 bytes read as a 32-bit number, least significant byte first; word $w$ of a state or of a keystream block is its bytes $4w$ to $4w + 3$ |
| **state** | the 16 words, 64 bytes, that the ChaCha20 block function works on (@sec:vi-2) |
| **keystream block** | the 64 bytes that one run of the ChaCha20 block function gives; a block of data meets all 64 of each of three |
| **stream** | one of three ChaCha20 keystreams, A, B and C, each with a nonce of its own and a key of its own for every segment |
| **segment** | the $2^n$ blocks that share three keys: segment $s$ holds blocks $s \cdot 2^n$ to $(s+1) \cdot 2^n - 1$, the first being number 0, and the last segment of a file may have fewer |
| $n$, **level** | the byte of the header that sets the size of a segment, 0 to 16; the level of an encryption sets it: 8 at `medium`, 2 at `high`, 0 at `max` |
| $K$ | the 64 bytes that every key of a file is made from: the eight keys of the key file, or 64 bytes of Argon2 output for a phrase |
| $K_{tw}$, $K_{mac}$ | the tweak key and the MAC key of a file, 64 bytes each |
| $\lambda$ | the mask of the length byte of the padding, 1 byte |
| **nonce** | 12 random bytes in the header; there are three, nonce A, B and C, one for each stream, the same for every block of a file |
| $T_s^A$, $T_s^B$, $T_s^C$ | the three keys of segment $s$, 32 bytes each: the ChaCha20 keys of the three streams in every block of the segment |
| $U_k$ | the 64 bytes that hold key C of segments $2k$ and $2k+1$ |
| **instance** | the ChaCha20 block function of one stream under a key of a segment, with counter $j \bmod 2^{32}$: three instances, one of each stream, encrypt one block |

Glyphs used in the byte maps:

```
m   plaintext byte              A B C   keystream bytes of streams A, B and C
c   ciphertext byte             #       a byte that depends on the one followed
                                .       a byte that does not
```

## Where block $j$ sits in the file {#sec:vi-1}

### The container {#sec:vi-1-1}

```
offset  0      4      8   9        41       53       65       77
        ┌──────┬──────┬───┬────────┬────────┬────────┬────────┬────────┬───┬──────────┬────────────────┐
        │ G C  │ logm │ n │  salt  │nonce A │nonce B │nonce C │  c_0   │ … │ c_(N-1)  │      tag       │
        │01 40 │ t p v│1 B│  32 B  │  12 B  │  12 B  │  12 B  │  64 B  │   │   64 B   │      64 B      │
        └──────┴──────┴───┴────────┴────────┴────────┴────────┴────────┴───┴──────────┴────────────────┘
                        │     │        │        │        │
                        │     │        └────────┴────────┴── each goes into the ChaCha20 state of its stream,
                        │     │                              and all three into the tweak key
                        │     └── goes into every key
                        └── 2^n blocks to a segment; goes into the tweak key
```

Three kinds of header field reach into the cipher. The byte $n$ sets the size of a segment and is part of the message of the tweak key. The **salt** is part of every HMAC message that makes a key of the file. The three **nonces** are part of the message of the tweak key, and each is words 13 to 15 of the ChaCha20 state of its stream in every block. No block depends on another block: block $j$ needs only $m_j$, the keys of its segment, $j$ and the nonces. Salt and nonces are drawn at random inside the sealing routine for every file; an all-zero salt or nonce, or two equal nonces, is error 14.

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 4 | magic | `47 43 01 40`: `G`, `C`, 1, 0x40 |
| 4 | 4 | KDF bytes | the log2 of the Argon2 memory in KiB, the passes `t`, the lanes `p`, the variant `v` (0 is Argon2id, 1 is Argon2i) |
| 8 | 1 | $n$ | 0 to 16: a segment has $2^n$ blocks; 8, 2 or 0 in a file that the program writes. A file with an $n$ above 16 is refused (error 13) before any key is derived |
| 9 | 32 | salt | random |
| 41 | 12 | nonce A | random; the nonce of stream A in every block of the file |
| 53 | 12 | nonce B | random; the nonce of stream B |
| 65 | 12 | nonce C | random; the nonce of stream C |
| 77 | 64 for each block | $c_0 \dots c_{N-1}$ | the ciphertext blocks, $N \ge 1$ |
| after the last block | 64 | tag | HMAC-SHA-512 under the MAC key over every byte before it, $n$ included |

| Level | $n$ | Blocks of a segment | Bytes of a segment |
|---|---|---|---|
| `max` | 0 | 1 | 64 |
| `high` | 2 | 4 | 256 bytes |
| `medium`, the default | 8 | 256 | 16 KiB |
| none: read only | 0 to 16 | up to 65536 | up to 4 MiB |

The header is 77 bytes. A message of $b$ bytes has $N = \lfloor b/64 \rfloor + 1$ blocks in $\lceil N/2^n \rceil$ segments, so its container is $77 + 64N + 64$ bytes, whatever $n$ is:

| Message | Blocks $N$ | Segments at `medium`, `high`, `max` | Container |
|---|---|---|---|
| 0 to 63 bytes | 1 | 1, 1, 1 | 77 + 64 + 64 = 205 bytes, the smallest |
| 152 bytes (the message in `test/format-1.4.0/hello.bin`) | 3 | 1, 1, 3 | 77 + 192 + 64 = 333 bytes |
| 19150 bytes (`test/format-1.4.0/segments.txt`) | 300 | 2, 75, 300 | 77 + 19200 + 64 = 19341 bytes |
| 1 MiB = 1048576 bytes | 16385 | 65, 4097, 16385 | 77 + 1048640 + 64 = 1048781 bytes |

The four KDF bytes say what a phrase goes through:

| Keys from | Bytes 4 to 7 | Meaning |
|---|---|---|
| a phrase | `15 06 04 01` | Argon2i, 2^21 KiB = 2 GiB, 6 passes, 4 lanes |
| a phrase, with the word `argon2id` | `15 01 04 00` | Argon2id, 2 GiB, 1 pass, 4 lanes |
| a key file | `15 01 04 00` | no KDF runs; the bytes are covered by the tag like the rest of the header |

Decryption accepts only these two sets; any other KDF bytes are error 13 before Argon2 runs.

### The e-mail form {#sec:vi-1-2}

`act=em` writes the same container as text. The container and one end marker, the byte `FF`, are written three bytes to four characters, with a line break after every 60 characters, between two tag lines that name the format, `GroovyChaCha 1.4.0`. This is `test/format-1.4.0/hello-phrase.gcha`, a container of 333 bytes (3 blocks):

```
                                                                    an empty line
*BEGIN GroovyChaCha 1.4.0 message, valid char: 446                  N = 446 characters follow
                                                                    an empty line
FoA1E1I61048XsImuKNJvvxibqkF0bMvj;Z;cgCGPPEujuk;PBWKhL;GTR60        60 characters = 45 bytes on a line
YjV63AQ:RNpDVwsnbafCTDwC4A9TKejTyvPdzgmz4BdLz1SzduWhbVxvylV:
  …                                                                 five more lines of 60
Qj9Uzp7FkP9Q6M71pAt9At;bzk                                          the last 26: 19 bytes
                                                                    an empty line
*END GroovyChaCha 1.4.0 message, CRC: C000E5B5                      a CRC-32 over the 334 bytes, eight hexadecimal digits
                                                                    an empty line
```

```
three bytes          aaaaaaaa bbbbbbbb cccccccc            most significant bit first
four characters      aaaaaa aabbbb bbbbcc cccccc           each a number 0..63

number                0 … 11           12 … 37     38 … 63
character             0 … 9  :  ;      A … Z       a … z
```

For a container of $L$ bytes the count is $\lceil 4(L+1)/3 \rceil$: 446 for the 333 bytes above, 275 for the smallest container of 205 bytes. The first characters `FoA1` are the first three bytes of the magic, `47 43 01`, written as four numbers of six bits, 17, 52, 12, 1. The CRC is the register of a CRC-32 over the container and the end marker, without the final inversion, written in capitals and read in either case; one that does not match is error 12. The CRC catches damage in transmission; the tag is the authentication. Everything from here on is about the binary container.

### From the key file or the phrase to the keys {#sec:vi-1-3}

Both ways in end in the same 64 bytes $K$. A key file holds them as eight lines of 16 hexadecimal digits. A phrase is brought into its canonical form and goes through Argon2 with the salt of the header, Argon2i by default and Argon2id with the word `argon2id`, and the 64 bytes of its output are $K$. From $K$ on there is one path: HMAC-SHA-512 under $K$ of a label and the salt, and for the tweak key also the byte $n$ and the three nonces, gives the tweak key, the MAC key and the mask of the length byte, and HMAC-SHA-512 under the tweak key gives the keys of the segments. Every label starts with the name of the format, written N below: `GroovyChaCha 1.4.0`. There is no cipher key of the file: the keys of a segment are its ChaCha20 keys.

```mermaid
flowchart TD
    kf["key file<br/>8 lines of 16 hex digits"]
    ph["phrase<br/>canonical form,<br/>20 to 1000 code points"]
    salt["salt<br/>32 B, random, in the header"]
    nb["n<br/>1 B, from the level, in the header"]
    nonces["nonce A, nonce B, nonce C<br/>12 B each, random, in the header"]
    a2["Argon2i<br/>2 GiB, 6 passes, 4 lanes<br/>with the word argon2id:<br/>Argon2id<br/>2 GiB, 1 pass, 4 lanes"]
    K["K<br/>64 B"]
    kf -- "64 bytes" --> K
    ph --> a2
    salt --> a2
    a2 -- "64 bytes" --> K

    subgraph underK["HMAC-SHA-512 under K: 3 calls"]
        direction TB
        m2["N tweak ‖ n ‖ salt ‖<br/>nonce A ‖ nonce B ‖ nonce C"]
        m3["N mac ‖ salt"]
        m4["N pad ‖ salt"]
    end
    K --> m2
    K --> m3
    K --> m4
    nb -.-> m2
    salt -.-> m2
    salt -.-> m3
    salt -.-> m4
    nonces -.-> m2

    m2 -- "64 bytes" --> tk["K_tw<br/>tweak key"]
    m3 -- "64 bytes" --> mac["K_mac<br/>MAC key"]
    m4 -- "first byte" --> lm["λ<br/>mask of the length byte"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class kf,ph,salt,nb,nonces src
    class a2,K,m2,m3,m4,tk,mac,lm once
```

The tweak key, the salt and $n$ then make the three keys of every segment:

```mermaid
flowchart TD
    tk["K_tw<br/>tweak key"]
    nb["n<br/>1 B, in the header"]
    salt["salt<br/>32 B, in the header"]
    j["block number j"] --> sg["segment s = floor(j / 2^n)"]
    nb -.-> sg

    subgraph underT["HMAC-SHA-512 under K_tw"]
        direction TB
        tab["N segment AB ‖ salt ‖ s<br/>s: 8 bytes, most significant first<br/>one call per segment"]
        tc["N segment C ‖ salt ‖ k<br/>k = s / 2 rounded down, 8 bytes<br/>one call per pair of segments"]
    end
    tk --> tab
    tk --> tc
    sg --> tab
    sg --> tc
    salt -.-> tab
    salt -.-> tc
    tab -- "64 bytes" --> DAB["T_s^A: the first 32 B<br/>T_s^B: the last 32 B"]
    tc -- "64 bytes: U_k" --> DC["T_s^C: the first 32 B of U_k<br/>if s is even, the last 32 B<br/>if s is odd"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class nb,salt,j src
    class tk once
    class sg,tab,tc,DAB,DC per
```

and with the three nonces, the mask and the MAC key they make the blocks and the tag of the file:

```mermaid
flowchart TD
    lm["λ<br/>mask of the length byte"]
    DAB["T_s^A, T_s^B<br/>keys A and B of segment s"]
    DC["T_s^C<br/>key C of segment s"]
    nonces["nonce A, nonce B, nonce C<br/>12 B each, in the header"]
    mac["K_mac<br/>MAC key"]

    msg["message"] --> padn["padding"]
    lm --> padn
    padn --> mode["three ChaCha20 streams<br/>under T_s^A, T_s^B, T_s^C,<br/>counter j, nonces A, B, C"]
    DAB --> mode
    DC --> mode
    nonces --> mode
    mode --> body["c_0 … c_(N-1)"]
    body --> tag["tag<br/>HMAC-SHA-512 under K_mac<br/>of header ‖ c_0 … c_(N-1)"]
    mac --> tag
    body --> cont["container<br/>header ‖ c_0 … c_(N-1) ‖ tag"]
    tag --> cont

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class nonces,msg src
    class mac,lm,padn,tag,cont once
    class DAB,DC,mode,body per
```

Grey is what comes in, blue is done once per file, amber for every segment, pair of segments or block. The five kinds of HMAC message, byte for byte:

```
under K                                                                                bytes       what is kept of the 64 bytes of output

 ┌────────────────────────────┬────────┬──────────┬──────────┬──────────┬──────────┐
 │ "GroovyChaCha 1.4.0 tweak" │ n      │ salt     │ nonce A  │ nonce B  │ nonce C  │      93       all 64: K_tw
 │ 24 bytes                   │ 1 byte │ 32 bytes │ 12 bytes │ 12 bytes │ 12 bytes │
 └────────────────────────────┴────────┴──────────┴──────────┴──────────┴──────────┘
 ┌──────────────────────────┬──────────┐
 │ "GroovyChaCha 1.4.0 mac" │ salt     │                                                  54       all 64: K_mac
 │ 22 bytes                 │ 32 bytes │
 └──────────────────────────┴──────────┘
 ┌──────────────────────────┬──────────┐
 │ "GroovyChaCha 1.4.0 pad" │ salt     │                                                  54       the first byte: λ
 │ 22 bytes                 │ 32 bytes │
 └──────────────────────────┴──────────┘

under K_tw

 ┌─────────────────────────────────┬──────────┬─────────────────────┐
 │ "GroovyChaCha 1.4.0 segment AB" │ salt     │ segment number s    │                     69       bytes 0..31: T_s^A, 32..63: T_s^B
 │ 29 bytes                        │ 32 bytes │ 8 bytes, big-endian │
 └─────────────────────────────────┴──────────┴─────────────────────┘
 ┌────────────────────────────────┬──────────┬─────────────────────┐
 │ "GroovyChaCha 1.4.0 segment C" │ salt     │ pair number k       │                      68       U_k: bytes 0..31: T_2k^C, 32..63: T_2k+1^C
 │ 28 bytes                       │ 32 bytes │ 8 bytes, big-endian │
 └────────────────────────────────┴──────────┴─────────────────────┘
```

The labels differ in the words after the name of the format, so the keys are outputs of one function under $K$, or under $K_{tw}$, at different inputs. Every bit of $K$ and of the salt goes into every one of them, and every bit of $n$ and of the three nonces goes into the tweak key and through it into every key of a segment. The MAC key and the mask do not depend on $n$, and the tag covers it in the header; two files of one key file with the same salt and the same three nonces at two levels have tweak keys of their own. $K$, $K_{tw}$ and $K_{mac}$ have 64 bytes, half a block of SHA-512, so HMAC uses them as they are. Every message has at most 93 bytes, and with the padding of SHA-512 it fits one block of 128 bytes, so every HMAC call here is two compressions once the key pads are absorbed. Why the function is HMAC-SHA-512, and the phrase and Argon2, are the subject of [@sec:an-5; @sec:an-9].

### The padding of the last block {#sec:vi-1-4}

The message is filled up to whole blocks before the first block is encrypted, with 1 to 64 bytes, so the last block holds 0 to 63 bytes of the message. The fill is random. The last byte says how many bytes of the last block are data, in six bits:

```
the last block before encryption, with cnt bytes of data (0 ≤ cnt ≤ 63)

byte      0 ………………………… cnt-1  cnt …………………………… 62       63
         ┌──────────────────┬────────────────────┬─────────────┐
         │ data             │ random fill        │ length byte │
         │ cnt bytes        │ 63 - cnt bytes     │ 1 byte      │
         └──────────────────┴────────────────────┴─────────────┘
                             ╰ padding: 64 - cnt bytes, 1 to 64 ╯

the length byte    bit     7   6   5   4   3   2   1   0
                         ┌───┬───┬───────────────────────┐
                         │ r │ r │          cnt          │      r: a random bit;  cnt: 0 to 63 in six bits
                         └───┴───┴───────────────────────┘
                   ⊕       λ, 8 bits: the first byte of HMAC-SHA-512 under K with the label " pad"
```

| Message | Blocks | `cnt` | Padding |
|---|---|---|---|
| 0 bytes | 1 | 0 | 64 bytes: a whole block |
| 1 byte | 1 | 1 | 63 bytes |
| 63 bytes | 1 | 63 | 1 byte: the length byte alone |
| 64 bytes | 2 | 0 | 64 bytes: a whole block |
| 152 bytes (the message in `test/format-1.4.0/hello.bin`) | 3 | 24 | 40 bytes |

On decryption the tag is checked first; then the blocks are decrypted, the last byte is XORed with $\lambda$, its low six bits give `cnt`, and the 64 - `cnt` bytes of padding are wiped and cut off.

## The block: three ChaCha20 states {#sec:vi-2}

A block of data is 64 bytes; the ChaCha20 block function of [RFC 8439](#ref-rfc-8439), section 2.3, works on a state of 16 words of 32 bits, 64 bytes, written as four rows of four. Block $j$ of segment $s$ has three states, one for each stream; for stream X, which is A, B or C, the state is filled like this:

```
the ChaCha20 state of stream X for block j of segment s (numbers are words 0..15)

           column 0          column 1          column 2          column 3
   row 0    0 61707865        1 3320646e        2 79622d32        3 6b206574         constants: "expand 32-byte k"
   row 1    4 T_s^X 0..3      5 T_s^X 4..7      6 T_s^X 8..11     7 T_s^X 12..15     key: T_s^X, bytes 0..15
   row 2    8 T_s^X 16..19    9 T_s^X 20..23   10 T_s^X 24..27   11 T_s^X 28..31     key: T_s^X, bytes 16..31
   row 3   12 j mod 2^32     13 nonce X 0..3   14 nonce X 4..7   15 nonce X 8..11    counter; nonce X of the header
```

Every word is read from its four bytes least significant byte first (little-endian), whatever the byte order of the machine; the constants are the 16 bytes of the text `expand 32-byte k` read that way. Words 4 to 11 are the key of segment $s$ for stream X, one half of a 64-byte HMAC output (@sec:vi-3). Word 12 is the counter, the block number $j$ modulo $2^{32}$, the same in the three streams. Words 13 to 15 are the 12 bytes of nonce X, the same for every block of the file.

The block function gives 64 bytes, the keystream block, word 0 first, each word written little-endian. All 64 bytes of each of the three keystream blocks meet the block of data:

```
            byte  0   1   2  …  63
keystream A       A   A   A  …   A      64 bytes: ChaCha20(T_s^A, j mod 2^32, nonce A)
keystream B       B   B   B  …   B      64 bytes: ChaCha20(T_s^B, j mod 2^32, nonce B)
keystream C       C   C   C  …   C      64 bytes: ChaCha20(T_s^C, j mod 2^32, nonce C)
plaintext block   m   m   m  …   m      m_j, 64 bytes (padded)
                  ⊕   ⊕   ⊕      ⊕      the four bytes at a position are XORed
                  ─────────────────
ciphertext block  c   c   c  …   c      c_j, 64 bytes
```

The steps that act on the block and on the state:

| Step | Touches | Moves bits? |
|---|---|---|
| `⊕ keystream` | every byte of the block, position for position, once for each stream | no |
| `a += b` | one word, by another word, modulo $2^{32}$ | carries move up inside the word |
| `d ^= a` | one word, by another word, bit for bit | no |
| `d <<<= r` | one word, rotated by a fixed $r$ | yes, inside its word |
| the final addition of the input state | every word, by the word at its place | carries move up inside the word |

The XOR of the block never moves a byte; only the rounds of ChaCha20 do (@sec:vi-6).

## The keys of a segment {#sec:vi-3}

### How 64 bytes make two keys {#sec:vi-3-1}

Every segment has three keys of 32 bytes, one for each stream. One HMAC-SHA-512 call under $K_{tw}$ of the label `GroovyChaCha 1.4.0 segment AB`, the salt and the segment number $s$ gives 64 bytes: the first 32 are key A of segment $s$, $T_s^A$, the last 32 key B, $T_s^B$. One call of the label `GroovyChaCha 1.4.0 segment C`, the salt and the pair number $k = \lfloor s/2 \rfloor$ gives 64 bytes, $U_k$: the first 32 are key C of segment $2k$, the last 32 key C of segment $2k+1$. Every output is used whole, and every key for one segment. The messages are drawn byte for byte in @sec:vi-1-3.

```
output for segment s, label segment AB     bytes   0 …………………… 31 │ 32 …………………… 63
                                                   T_s^A          │ T_s^B

U_k, label segment C                       bytes   0 …………………… 31 │ 32 …………………… 63
                                                   T_2k^C         │ T_2k+1^C
```

The keys of a segment serve every block of the segment, each block at its own counter. At $n = 8$:

| Block $j$ | Segment $s$ | Last 8 bytes of the message for keys A and B | Pair $k$ | Key C | Counter, word 12 |
|---|---|---|---|---|---|
| 0 | 0 | `00 00 00 00 00 00 00 00` | 0 | the first half of $U_0$ | 0 |
| 255 | 0 | `00 00 00 00 00 00 00 00` | 0 | the first half of $U_0$ | 255 |
| 256 | 1 | `00 00 00 00 00 00 00 01` | 0 | the last half of $U_0$ | 256 |
| 66304 | 259 | `00 00 00 00 00 00 01 03` | 129 | the last half of $U_{129}$ | 66304 |
| $2^{32}-1$ | $2^{24}-1$ | `00 00 00 00 00 ff ff ff` | $2^{23}-1$ | the last half of $U_{2^{23}-1}$ | $2^{32}-1$ |
| $2^{32}$ | $2^{24}$ | `00 00 00 00 01 00 00 00` | $2^{23}$ | the first half of $U_{2^{23}}$ | 0 |

The segment number goes into the message whole, as 8 bytes, and so does the pair number; the counter of every stream holds the low 32 bits of the block number. $2^n$ divides $2^{32}$, so the counter wraps where a segment ends, after 256 GiB: block $2^{32}-1$ is the last of its segment and block $2^{32}$, at counter 0 again, the first of the next, and no key meets one counter twice.

The HMAC key is the tweak key $K_{tw}$, 64 bytes, which is made from $K$, $n$, the salt and the nonces (@sec:vi-1-3). SHA-512 has a block of 128 bytes, so $K_{tw}$ is zero-padded, XORed with the two HMAC pad constants and absorbed once when the cipher is set up; each call starts from a copy of those two states.

```mermaid
flowchart LR
    K["K_tw<br/>64 B, zero-padded to 128 B"]
    K --> ip["K_tw ⊕ 0x36 × 128"] --> inner["SHA-512 state <i>inner</i><br/>computed once per file"]
    K --> op["K_tw ⊕ 0x5c × 128"] --> outer["SHA-512 state <i>outer</i><br/>computed once per file"]
    inner -. "copy" .-> a["absorb 69-byte message (segment AB)<br/>or 68-byte message (segment C)<br/>1 compression"]
    a --> dg["64-byte inner digest"]
    outer -. "copy" .-> b["absorb inner digest<br/>1 compression"]
    dg --> b
    b --> out["64 bytes<br/>T_s^A ‖ T_s^B, or U_k"]
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class K,ip,op,inner,outer once
    class a,dg,b,out per
```

Blue is done once per file, amber once per segment or pair of segments. A message of 69 or 68 bytes with the 17 bytes of padding and length fits one block of SHA-512, and so does the inner digest of 64 bytes, so one call is two compressions. One call for keys A and B serves the $2^n$ blocks of a segment, and one for key C the $2^{n+1}$ blocks of a pair of segments: three compressions for 256 blocks at `medium`, for 4 at `high`, and for one block at `max`. The cipher takes the blocks in runs of up to eight, and makes keys A and B of a segment when its first block comes and the output for key C when the first block of a pair of segments comes (`crypt` in `src/groovychacha_cipher.cpp`).

### Where the key bytes land: one key for the blocks of a segment {#sec:vi-3-2}

The 32 bytes of $T_s^X$ are the key of the ChaCha20 block function of stream X in every block of segment $s$: words 4 to 11 of its state, four bytes to a word, little-endian (@sec:vi-2). A key is not XORed onto the data; it reaches the data only through the keystream.

```
T_s^X     byte    0  1  2  3 │ 4  5  6  7 │ … │ 28 29 30 31
                  ───────────┼────────────┼───┼────────────
state     word         4     │     5      │ … │     11
                  (byte 0 is the least significant byte of word 4)
```

Within a segment each stream is ChaCha20 as it is normally used, one key and one nonce at counters that follow each other:

```
segment s at n = 2: blocks 4s to 4s+3, all four under the keys T_s^A, T_s^B and T_s^C

block j               4s            4s+1          4s+2          4s+3
counter, word 12      4s            4s+1          4s+2          4s+3          (mod 2^32)
keystream A           CC(T_s^A)     CC(T_s^A)     CC(T_s^A)     CC(T_s^A)     nonce A
keystream B           CC(T_s^B)     CC(T_s^B)     CC(T_s^B)     CC(T_s^B)     nonce B
keystream C           CC(T_s^C)     CC(T_s^C)     CC(T_s^C)     CC(T_s^C)     nonce C
plaintext block       m_4s          m_4s+1        m_4s+2        m_4s+3
                      ⊕             ⊕             ⊕             ⊕             the four blocks at a place are XORed
                      ─────────     ─────────     ─────────     ─────────
ciphertext block      c_4s          c_4s+1        c_4s+2        c_4s+3

CC(T): the 64-byte ChaCha20 block of key T at the counter of its column and the nonce of its stream
```

Encryption of the two blocks of segment 0 at $n = 1$, under the same three keys:

```mermaid
flowchart LR
    hab["HMAC under K_tw<br/>segment AB, s = 0"] --> tab["T_0^A, T_0^B<br/>32 B each"]
    hc["HMAC under K_tw<br/>segment C, k = 0"] -- "first 32 B of U_0" --> tc["T_0^C<br/>32 B"]
    n["nonces A, B, C"] --> g0
    n --> g1
    tab --> g0["three streams<br/>counter 0"]
    tc --> g0
    tab --> g1["three streams<br/>counter 1"]
    tc --> g1
    g0 -- "3 × 64 B" --> x0(("⊕"))
    m0["m_0"] --> x0
    x0 --> c0["c_0"]
    g1 -- "3 × 64 B" --> x1(("⊕"))
    m1["m_1"] --> x1
    x1 --> c1["c_1"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef data fill:#bfdbfe,stroke:#1d4ed8
    classDef per fill:#fef3c7,stroke:#b45309
    class g0,g1 core
    class n,m0,m1,x0,x1,c0,c1 data
    class hab,hc,tab,tc per
```

Decryption of block $j$ needs $c_j$, the keys of its segment, $j$ and the three nonces, and is the same operation:

```
encryption    c_j  =  m_j  ⊕  ChaCha20( T_s^A, j mod 2^32, nonce A )
                           ⊕  ChaCha20( T_s^B, j mod 2^32, nonce B )
                           ⊕  ChaCha20( T_s^C, j mod 2^32, nonce C ),     s = floor(j / 2^n)
decryption    m_j  =  c_j ⊕ the same three keystream blocks
```

The keys of a segment serve that segment alone; the salt in every message and the salt, the nonces and $n$ in the tweak key make them depend on the file.

### What is fixed per file, per segment and per block {#sec:vi-3-3}

```mermaid
flowchart LR
    subgraph file["computed once per file"]
        direction TB
        tk["K_tw, 64 B"]
        mk["K_mac, 64 B"]
        lm["λ, 1 B"]
        nc["nonces A, B, C<br/>12 B each, from the header"]
        sl["salt, 32 B<br/>from the header"]
        nb["n, 1 B<br/>from the header"]
        tk --> H["HMAC pad states<br/>2 compressions"]
    end
    subgraph seg["computed for every segment s"]
        direction TB
        Tm["69-byte message<br/>and, for every second segment,<br/>68-byte message"]
        Tm --> T["T_s^A, T_s^B, T_s^C, 32 B each<br/>1.5 HMAC calls"]
    end
    subgraph blk["computed for every block j"]
        direction TB
        idx["block number j"] --> sg["segment s = floor(j / 2^n)"]
        idx --> ctr["counter j mod 2^32"]
    end
    H --> Tm
    sl --> Tm
    nb --> sg
    sg --> Tm
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef blk fill:#dcfce7,stroke:#15803d
    class tk,mk,lm,nc,sl,nb,H once
    class Tm,T per
    class idx,sg,ctr blk
```

Blue is done once per file, amber once per segment, green for every block.

| | Fixed for | Changes with |
|---|---|---|
| $K$ | the key file; with a phrase, the file | the salt, with a phrase |
| $K_{tw}$ | the file | the salt, the three nonces and $n$ |
| $K_{mac}$, $\lambda$ | the file | the salt |
| the nonces | the file | drawn at random for every file |
| $n$ | the file | the level of the encryption |
| $T_s^A$, $T_s^B$, $T_s^C$ | the segment | the segment number, and through $K_{tw}$ the salt, the nonces and $n$ |
| the counter | the block | the block number, modulo $2^{32}$ |

## One block through three streams {#sec:vi-4}

Colours: blue for the data and the XOR, red for the rounds of ChaCha20, grey for the inputs of the states.

```mermaid
flowchart TD
    ta["T_s^A<br/>key A, 32 B"] --> sa["state of stream A<br/>constants ‖ T_s^A ‖ j mod 2^32 ‖ nonce A"]
    tb["T_s^B<br/>key B, 32 B"] --> sb["state of stream B<br/>constants ‖ T_s^B ‖ j mod 2^32 ‖ nonce B"]
    tc["T_s^C<br/>key C, 32 B"] --> sc["state of stream C<br/>constants ‖ T_s^C ‖ j mod 2^32 ‖ nonce C"]
    sa --> ca["ChaCha20 block function<br/>20 rounds, + input state"]
    sb --> cb["ChaCha20 block function<br/>20 rounds, + input state"]
    sc --> cc["ChaCha20 block function<br/>20 rounds, + input state"]
    ca -- "64 B" --> X(("⊕"))
    cb -- "64 B" --> X
    cc -- "64 B" --> X
    m["m_j<br/>plaintext block, 64 B"] --> X
    X --> c["c_j<br/>ciphertext block, 64 B"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef data fill:#bfdbfe,stroke:#1d4ed8
    classDef key fill:#e5e7eb,stroke:#374151
    class ca,cb,cc core
    class m,X,c data
    class ta,tb,tc,sa,sb,sc key
```

Seen as a stack, from top to bottom:

```
           constants                               fixed, public
           T_s^A, T_s^B, T_s^C     ──┐
                                     ├── the three states   secret, the blocks of segment s only
           j mod 2^32              ──┘                      in the file: the position of the block
           nonces A, B, C                                   in the file: the header
        double round 1 … double round 10, in each stream    20 rounds, 80 quarter rounds each
           + input state                                    word by word
           = three keystream blocks, 64 B each              secret; all 64 bytes of each used
           ⊕ m_j                                            known to whoever knows the plaintext
           = c_j                                            visible
```

The XOR with the plaintext is the only step outside ChaCha20. Decryption is the same operation: the three keystream blocks are XORed onto $c_j$ and give $m_j$. In the code the keys of up to eight blocks are made, `chacha20_blocks` runs the block functions of each stream for those blocks in one call, and the three keystream blocks are XORed onto each block (`crypt` in `src/groovychacha_cipher.cpp`).

Someone who knows the plaintext of a block sees the XOR of its three keystream blocks, $m_j \oplus c_j$, and no keystream block alone. Three keys of 256 bits stand behind 512 bits. At $n = 0$, the level `max`, every key is used for one block, and about $2^{256}$ triples of keys fit a known block, the true one among them, with nothing to tell them apart. From $n = 1$ on, two known blocks of one segment show two such XORs under the same three keys, 1024 bits against 768 bits of key, and they fix the keys: a meet-in-the-middle finds them with about $2^{512}$ operations and memory for $2^{256}$ keystream blocks, the level of the search for $K$. The keys of a segment open that segment of that file and nothing else. A key makes $2^n$ keystream blocks at one nonce, 256 at `medium`, and none of them is seen alone. What this buys and costs is in [@sec:an-3; @sec:an-7-7; @sec:an-7-8].

## Following one plaintext byte {#sec:vi-5}

Start with byte 0 of block $j$ and ask which bytes depend on it. The plaintext does not go into ChaCha20: the three keystream blocks of block $j$ are made from the keys of its segment, the counter and the nonces alone. A plaintext byte is XORed with the three keystream bytes at its position, and that is all it meets.

```
            byte      0   1   2   3   4   …  63
plaintext             #   .   .   .   .   …   .      the byte followed: byte 0 of m_j
keystream A, B, C     .   .   .   .   .   …   .      do not depend on m_j
                      ───────────────────────────
ciphertext            #   .   .   .   .   …   .      byte 0 of c_j only

   bytes              1
```

There is no diffusion inside a block: byte $q$ of $c_j$ depends on byte $q$ of $m_j$ and on byte $q$ of each of the three keystream blocks, and bit $r$ of it on bit $r$ of each. Starting from any other byte gives the same count, 1. Every keystream byte depends on every bit of its key, of the counter and of its nonce through the 20 rounds (@sec:vi-6).

Across blocks there is no chain:

```
encryption: one changed byte of m_j

block              j-1       j         j+1       j+2       …
ciphertext         .         one byte  .         .         .      the same byte of c_j, the same bits flipped;
                                                                  no other block changes

decryption: one changed bit of c_j (the tag check rejects it before any block is decrypted: error 13)

block              j-1       j         j+1       j+2       …
plaintext          .         one bit   .         .         .      the same bit of m_j flipped; nothing else
```

A flipped ciphertext bit flips the same plaintext bit, as in any stream cipher; the tag, 64 bytes of HMAC-SHA-512 over the header and every block, checked before anything is decrypted, is what refuses a changed file. `test_primitives` checks that one changed key bit changes between 192 and 320 of the 512 bits of a keystream block.

For an attacker these facts mean that a change of the ciphertext is a change of the plaintext that he can aim: he flips the bits that he chooses, and where he knows a plaintext block he can put any block in its place, $c_j' = c_j \oplus m_j \oplus m_j'$. The tag is the only guard against that, and making a changed file pass it is one success in $2^{512}$ tries ([@sec:an-5-4; @sec:an-7-3]).

## Inside the ChaCha20 box {#sec:vi-6}

The red boxes of @sec:vi-4 are the diagram below: the block function of [RFC 8439](#ref-rfc-8439), section 2.3. There is no key schedule: the key, a key of the segment, goes into the state as it is. Two implementations give the same bytes. The portable code runs one block at a time on 16 words of 32 bits. Where the build has it (the CMake option `GROOVYCHACHA_SIMD`, on by default) and the CPU can run it, the vector code runs, chosen at run time: AVX2 on x86-64, eight blocks at once, one block in each 32-bit lane of a register, each lane with its own key and counter; NEON on arm64, four blocks at once. The cipher hands it the blocks of each stream eight at a time and runs the rest on the portable code. Both use only additions, XORs and fixed rotations: no branch and no memory address depends on the key or the data. The picture is the same; only the order of evaluation differs. SHA-512 has two implementations in the same way: portable code, and code with the SHA-512 instructions of the CPU.

```mermaid
flowchart TD
    subgraph setup["the state of a stream, for every block"]
        direction TB
        c["constants<br/>61707865 3320646e 79622d32 6b206574"] --> s["s: 16 words<br/>words 0..3 constants, 4..11 T_s^X,<br/>12 counter, 13..15 nonce X"]
        t["T_s^X &nbsp; 32 bytes"] --> s
        n["counter, nonce X"] --> s
    end
    subgraph word["for every keystream block"]
        direction TB
        x["x = s"] --> d1["double round 1<br/>column round, diagonal round"]
        d1 --> d2["double round 2"] --> dots["…"] --> d10["double round 10"]
        d10 --> add["x + s, word by word,<br/>modulo 2^32"] --> y["keystream block<br/>16 words, little-endian, 64 bytes"]
    end
    s --> x
    s --> add
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef once fill:#e0f2fe,stroke:#0369a1
    class x,d1,d2,dots,d10,add,y core
    class c,s,t,n once
```

The quarter round works on four words $a$, $b$, $c$, $d$; all additions are modulo $2^{32}$, and `<<<` is a rotation to the left:

```
a += b;   d ^= a;   d <<<= 16;
c += d;   b ^= c;   b <<<= 12;
a += b;   d ^= a;   d <<<= 8;
c += d;   b ^= c;   b <<<= 7;
```

A double round is a column round and a diagonal round, four quarter rounds each, on the state of @sec:vi-2:

```
column round                                    diagonal round

QR( x0, x4, x8,  x12 )     column 0             QR( x0, x5, x10, x15 )
QR( x1, x5, x9,  x13 )     column 1             QR( x1, x6, x11, x12 )
QR( x2, x6, x10, x14 )     column 2             QR( x2, x7, x8,  x13 )
QR( x3, x7, x11, x15 )     column 3             QR( x3, x4, x9,  x14 )

    0   1   2   3                                   0   1   2   3
    4   5   6   7          a quarter round          4   5   6   7        a quarter round takes
    8   9  10  11          takes one column         8   9  10  11        one word of each row,
   12  13  14  15                                  12  13  14  15        one column further each row
```

Ten double rounds are 20 rounds, 80 quarter rounds. Then the input state $s$ is added to the result word by word, and the 16 words are written out least significant byte first: word 0 is bytes 0 to 3 of the keystream block, word 15 bytes 60 to 63. A block of data uses all 64 bytes of each of its three keystream blocks. The code is `block` and `chacha20_quarter_round` in `src/chacha20.cpp` and `src/chacha20.h`; `test_primitives` checks it against the quarter round, block function and encryption vectors of RFC 8439, on both implementations.

A quarter round changes each of its four words twice and lets every one of them affect all four. A column round mixes the words of each column, and the diagonal round after it brings one word of every column together, so after two rounds every word of the state depends on all sixteen. After 20 rounds every keystream bit depends on every bit of the key, of the counter and of the nonce; the test of @sec:vi-5 measures it for the key bits. The published attacks on ChaCha reach 7.5 of the 20 rounds, and they need many keystream blocks of one key; what is known about ChaCha20 is in @sec:an-10.

## Work per block and per file {#sec:vi-7}

Counted from the code, for encryption and for decryption alike:

```
per 64-byte block at medium (n = 8)
  ChaCha20 block functions   ████████████    3      (one for each stream; 64 bytes out, all used)
  SHA-512 compressions       ██              0.51   (3 for the keys of a segment over its 256 blocks: 0.012;
                                                     0.5 for the tag: 64 of the 128 bytes of a block of SHA-512)
  64-byte XORs               ████████████    3      (the three keystream blocks onto the block)

per 64-byte block at high (n = 2)
  SHA-512 compressions       █████           1.25   (0.75 for the keys: 3 for a segment of 4 blocks;
                                                     0.5 for the tag); the rest as at medium

per 64-byte block at max (n = 0)
  SHA-512 compressions       ██████████████  3.5    (2 for keys A and B: one HMAC call, a 69-byte message;
                                                     1 for key C: one HMAC call, a 68-byte message, for two blocks;
                                                     0.5 for the tag); the rest as at medium

per file, before the first block
  SHA-512 compressions under K         8    (2 for the key pads of K, 2 for each of K_tw, K_mac, λ)
  SHA-512 compressions for K_tw        2    (the inner and the outer key pad, kept for every segment)
  with a phrase: Argon2               6 · 2^21 block compressions over 2 GiB with Argon2i,
                                      2^21 with Argon2id

per file, after the last block
  SHA-512 compressions for the tag    2 for the key pads of K_mac, ⌈(94 + 64N)/128⌉ for the header
                                      of 77 bytes and the ciphertext, 1 for the outer hash
```

One bar cell is a quarter of an operation. A quarter round is 4 additions, 4 XORs and 4 rotations of 32-bit words, so one block function is 320 of each and 16 additions of the input state. A file of $N$ blocks in $S = \lceil N/2^n \rceil$ segments takes $3N$ ChaCha20 block functions and

$$13 + 2S + 2\lceil S/2\rceil + \lceil (94 + 64N)/128\rceil$$

compressions of SHA-512:

| File | Blocks $N$ | ChaCha20 block functions | SHA-512 compressions at `medium`, `high`, `max` |
|---|---|---|---|
| the smallest, 205 bytes | 1 | 3 | 19, 19, 19 |
| `test/format-1.4.0/hello.bin`, 333 bytes | 3 | 9 | 20, 20, 26 |
| `test/format-1.4.0/segments.txt` sealed, 19341 bytes | 300 | 900 | 170, 390, 1064 |
| 1 MiB of message | 16385 | 49155 | 8403, 20499, 57363 |

The compressions per block tend to $0.5 + 3/2^n$: 0.51 at `medium`, 1.25 at `high` and 3.5 at `max`. A guess of $K$ against the smallest file takes 9 of the 19 compressions (the MAC key and the tag) and no ChaCha20 block function at all (@sec:an-5-7).

Measured with a key file on one core of an Intel Core Ultra 7 265 under Linux (`taskset`), the build of the `ci` preset, best of seven, with AVX2 and the SHA-512 instructions: 16 MiB take 0.053 s to encrypt and 0.046 s to decrypt at `medium`, about 317 MB/s, 0.070 s and 0.063 s at `high`, about 240 MB/s, and 0.126 s and 0.118 s at `max`, about 133 MB/s; with the portable SHA-512 code (`-DGROOVYCHACHA_SHA512=OFF`) 0.079 s and 0.068 s at `medium`, 0.127 s and 0.118 s at `high`, and 0.268 s and 0.259 s at `max`; with the portable ChaCha20 code (`-DGROOVYCHACHA_SIMD=OFF`) 0.112 s and 0.106 s at `medium`, 0.131 s and 0.122 s at `high`, and 0.185 s and 0.177 s at `max`. At `max` the keys take more than half of the time. At `medium` the keys cost little, and the three block functions and the tag of every block set it, so there the vector code of ChaCha20 makes the program faster, about 2.1 times. At `high` the keys take more than the tag, and the vector code makes the program about 1.9 times faster. The ChaCha20 keystream alone, the info line of `test_primitives` on the same machine, runs at 667 MB/s with the portable code and 3011 MB/s with AVX2. A phrase adds about 7.7 s with Argon2i and about 1.8 s with Argon2id; the peak memory with a phrase is 2.0 GiB.

For why the construction is built like this, read @part:security. For the functions behind each box, `derive_keys`, `keys_ab`, `keys_c`, `crypt`, `chacha20_blocks`, `pad64`, `unpad64`, `seal`, `unseal` and the constructor of `GroovyChaChaCipher`, read @part:implementation, `src/keys.cpp`, `src/groovychacha_cipher.cpp`, `src/chacha20.cpp`, `src/sha512.cpp` and `src/container.cpp`.
