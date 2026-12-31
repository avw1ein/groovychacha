# The scheme in pictures {#ch:pictures}

[]{#sec:vi-lead}GroovyChaCha writes file format GroovyChaCha 1.4.0, and reads it and the formats before it, GroovyChaCha 1.3.0, GroovyChaCha 1.2.0 and GroovyChaCha 1.0.0. In formats 1.2.0 and 1.0.0, blocks of 32 bytes are each XORed with the first half of one ChaCha20 keystream block under its own key, the tweak of the block. They differ in the name in their labels and tag lines, in their magic, and in the message of a tweak, which in format 1.2.0 also holds the salt of the file. In format 1.3.0, blocks of 64 bytes are each XORed with three whole ChaCha20 keystream blocks, one of each of three streams with nonces of their own, each under a key of its own for that block, and every key comes from a key of 512 bits through HMAC-SHA-512. Format 1.4.0 is format 1.3.0 with three keys for every segment of $2^n$ blocks in the place of three for every block, with $n$ in the header: 256 blocks at the level `medium`, 32 at `high`, one at `max`. The four formats are frozen: a change to any of them needs a new format name and magic.

This chapter draws the way from the key file or the phrase to the keys, and what happens to a single block on its way from plaintext to ciphertext: [@sec:vi-1; to @sec:vi-7] for formats 1.2.0 and 1.0.0, with a block of 32 bytes, @sec:vi-8 for format 1.3.0, with a block of 64 bytes, where it differs from them, and @sec:vi-9 for format 1.4.0, where it differs from format 1.3.0. It shows *where* every byte comes from and *where* it goes; the reasons why the construction is built this way are in @part:security, and the code that does it is described in @part:implementation. All labels, sizes and offsets are read from `src/groovychacha_cipher.cpp`, `src/keys.cpp`, `src/container.cpp`, `src/armor.cpp`, `src/sha256.cpp`, `src/sha512.cpp` and `src/chacha20.cpp`.

In one line, for block number $i$ of formats 1.2.0 and 1.0.0:

```
c_i  =  m_i ⊕ ChaCha20( T_i, i mod 2^32, nonce )[0..31]

format 1.2.0:  T_i  =  HMAC-SHA-256_Ktw( "GroovyChaCha 1.2.0 block" ‖ salt ‖ i )
format 1.0.0:  T_i  =  HMAC-SHA-256_Ktw( "GroovyChaCha 1.0.0 block" ‖ i )
```

and for block number $j$ of format 1.3.0, with $k = \lfloor j/2 \rfloor$:

```
c_j  =  m_j  ⊕  ChaCha20( T_j^A, j mod 2^32, nonce A )
             ⊕  ChaCha20( T_j^B, j mod 2^32, nonce B )
             ⊕  ChaCha20( T_j^C, j mod 2^32, nonce C )

T_j^A ‖ T_j^B  =  HMAC-SHA-512_Ktw( "GroovyChaCha 1.3.0 block AB" ‖ salt ‖ j )
U_k            =  HMAC-SHA-512_Ktw( "GroovyChaCha 1.3.0 block C" ‖ salt ‖ k )
T_j^C          =  the first 32 bytes of U_k for an even j, the last 32 for an odd j
```

and for block number $j$ of format 1.4.0, in segment $s = \lfloor j/2^n \rfloor$, with $k = \lfloor s/2 \rfloor$:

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

Everything below unpacks these lines: [@sec:vi-1; to @sec:vi-7] the first, @sec:vi-8 the second, @sec:vi-9 the third.

## Vocabulary and glyphs {#sec:vi-0}

| Term | Meaning in this chapter |
|---|---|
| **block** | 32 bytes = 256 bits, the unit the cipher works on; in formats 1.3.0 and 1.4.0 64 bytes = 512 bits ([@sec:vi-8; @sec:vi-9]) |
| **word** | 4 bytes read as a 32-bit number, least significant byte first; a block has 8 words, numbered 0..7; word $w$ is bytes $4w$ to $4w + 3$ |
| **state** | the 16 words, 64 bytes, that the ChaCha20 block function works on (@sec:vi-2) |
| **keystream block** | the 64 bytes that one run of the ChaCha20 block function gives; a block of data uses its first 32, and in formats 1.3.0 and 1.4.0 all 64 of each of three |
| $K$ | the 32 bytes that every key of a file is made from: the four keys of the key file, or 32 bytes of Argon2 output for a phrase; in formats 1.3.0 and 1.4.0 64 bytes, the eight keys of the key file or 64 bytes of Argon2 output |
| $K_{tw}$, $K_{mac}$ | the tweak key and the MAC key of a file, 32 bytes each, 64 in formats 1.3.0 and 1.4.0 |
| $\lambda$ | the mask of the length byte of the padding, 1 byte |
| **nonce** | 12 random bytes in the header, the same for every block of a file; formats 1.3.0 and 1.4.0 have three, nonce A, B and C, one for each stream |
| $T_i$ | the tweak of block $i$, 32 bytes: the ChaCha20 key of that block |
| **instance** | the ChaCha20 block function under $T_i$ with counter $i \bmod 2^{32}$: what encrypts exactly one block; in formats 1.3.0 and 1.4.0 three instances, one of each stream, encrypt one block |
| **stream** | in formats 1.3.0 and 1.4.0 one of three ChaCha20 keystreams, A, B and C, each with a nonce of its own and a key of its own for every block, in format 1.4.0 for every segment |
| $T_j^A$, $T_j^B$, $T_j^C$ | in format 1.3.0 the three keys of block $j$, 32 bytes each: the ChaCha20 keys of its three instances |
| **segment** | in format 1.4.0 the $2^n$ blocks that share three keys: segment $s$ holds blocks $s \cdot 2^n$ to $(s+1) \cdot 2^n - 1$, and the last segment of a file may have fewer (@sec:vi-9) |
| $n$, **level** | in format 1.4.0 the byte of the header that sets the size of a segment, 0 to 16; the level of an encryption sets it: 8 at `medium`, 5 at `high`, 0 at `max` |
| $T_s^A$, $T_s^B$, $T_s^C$ | in format 1.4.0 the three keys of segment $s$, 32 bytes each: the ChaCha20 keys of the three instances of every block of the segment |

Glyphs used in the byte maps:

```
m   plaintext byte              T   tweak byte      (the ChaCha20 key of this block only)
k   keystream byte              #   a byte that depends on the one followed
c   ciphertext byte             .   a byte that does not
```

## Where block $i$ sits in the file {#sec:vi-1}


### The container {#sec:vi-1-1}

```
offset  0      4      8        24       36
        ┌──────┬──────┬────────┬────────┬────────┬────────┬───┬──────────┬────────────────┐
        │ G C  │ logm │  salt  │ nonce  │  c_0   │  c_1   │ … │ c_(n-1)  │      tag       │
        │01 20 │ t p v│  16 B  │  12 B  │  32 B  │  32 B  │   │   32 B   │      32 B      │
        └──────┴──────┴────────┴────────┴────────┴────────┴───┴──────────┴────────────────┘
                        │          │
                        │          └── goes into the ChaCha20 state of every block
                        └── goes into every key
```

The layout is the same in formats 1.2.0 and 1.0.0; the magic says which one a file is (`01 20` for format 1.2.0, drawn here, `01 00` for format 1.0.0, and `01 30` for format 1.3.0, whose layout is in @sec:vi-8-1). Two header fields reach into the cipher: the **salt** is part of every HMAC message that makes a key of the file, and through the tweak key it is in every tweak, in format 1.2.0 also as part of the message of every tweak; the **nonce** is words 13 to 15 of the ChaCha20 state of every block. No block depends on another block: block $i$ needs only $m_i$, $T_i$, $i$ and the nonce. Salt and nonce are drawn at random inside the sealing routine for every file; an all-zero salt or nonce is error 14.

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 4 | magic | `47 43 01 20`: `G`, `C`, 1, 0x20 for format 1.2.0; `47 43 01 00`: `G`, `C`, 1, 0 for format 1.0.0 |
| 4 | 4 | KDF bytes | the log2 of the Argon2 memory in KiB, the passes `t`, the lanes `p`, the variant `v` (0 is Argon2id, 1 is Argon2i) |
| 8 | 16 | salt | random |
| 24 | 12 | nonce | random; the same for every block of the file |
| 36 | 32 for each block | $c_0 \dots c_{n-1}$ | the ciphertext blocks, $n \ge 1$ |
| after the last block | 32 | tag | HMAC-SHA-256 under the MAC key over every byte before it |

The header is 36 bytes. A message of $b$ bytes has $n = \lfloor b/32 \rfloor + 1$ blocks, so its container is $36 + 32n + 32$ bytes:

| Message | Blocks $n$ | Container |
|---|---|---|
| 0 to 31 bytes | 1 | 36 + 32 + 32 = 100 bytes, the smallest |
| 152 bytes (the message in `test/format-1.2.0/hello.bin` and `test/format-1.0.0/hello.bin`) | 5 | 36 + 160 + 32 = 228 bytes |
| 1 MiB = 1048576 bytes | 32769 | 36 + 1048608 + 32 = 1048676 bytes |

The four KDF bytes say what a phrase goes through:

| Keys from | Bytes 4 to 7 | Meaning |
|---|---|---|
| a phrase | `15 06 04 01` | Argon2i, 2^21 KiB = 2 GiB, 6 passes, 4 lanes |
| a phrase, with the word `argon2id` | `15 01 04 00` | Argon2id, 2 GiB, 1 pass, 4 lanes |
| a key file | `15 01 04 00` | no KDF runs; the bytes are covered by the tag like the rest of the header |

Decryption accepts only these two sets; any other KDF bytes are error 13 before Argon2 runs.

### The e-mail form {#sec:vi-1-2}

`act=em` writes the same container as text. The container and one end marker, the byte `FF`, are written three bytes to four characters, with a line break after every 60 characters; the tag lines name the format, `GroovyChaCha 1.3.0`, `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`, and the lines between them are the same for the same bytes. This is `test/format-1.0.0/hello-phrase.gcha`, a container of 228 bytes (5 blocks):

```
                                                                    an empty line
*BEGIN GroovyChaCha 1.0.0 message, valid char: 306                  N = 306 characters follow
                                                                    an empty line
FoA101I6106g629JapXZGhuK2vkDw8JfLCv:uTwY4X64ApyN3UWBH98OtxgN        60 characters = 45 bytes on a line
7LLNIhEwxJGSAvWB7ma1iLGWQuUD:t8:pLMHP1mEbx2Id7PuV1QKxetvpDre
  …                                                                 three more lines of 60
mhcFzk                                                              the last 6: 4 bytes
                                                                    an empty line
*END GroovyChaCha 1.0.0 message, CRC: -1241924087                   a CRC-32 over the 229 bytes, as a signed number
                                                                    an empty line
```

```
three bytes          aaaaaaaa bbbbbbbb cccccccc            most significant bit first
four characters      aaaaaa aabbbb bbbbcc cccccc           each a number 0..63

number                0 … 11           12 … 37     38 … 63
character             0 … 9  :  ;      A … Z       a … z
```

For a container of $n$ bytes the count is $N = \lceil 4(n+1)/3 \rceil$: 306 for the 228 bytes above, 135 for the smallest container of 100 bytes. The first characters `FoA1` are the first three bytes of the magic, `47 43 01`, the same in every format, written as four numbers of six bits, 17, 52, 12, 1. The CRC catches damage in transmission; the tag is the authentication. Everything from here on is about the binary container.

### From the key file or the phrase to the keys {#sec:vi-1-3}

In formats 1.2.0 and 1.0.0 both ways in end in the same 32 bytes $K$ (format 1.3.0: @sec:vi-8-2). A key file holds them as four lines of 16 hexadecimal digits. A phrase is brought into its canonical form and goes through Argon2 with the salt of the header, Argon2i by default and Argon2id with the word `argon2id`, and the 32 bytes of its output are $K$. From $K$ on there is one path: HMAC-SHA-256 under $K$ of a label and the salt gives the tweak key, the MAC key and the mask of the length byte, and HMAC-SHA-256 under the tweak key gives the tweaks. Every label starts with the name of the format, written N below: `GroovyChaCha 1.2.0` or `GroovyChaCha 1.0.0`. There is no cipher key of the file: the tweak of a block is its ChaCha20 key.

```mermaid
flowchart TD
    kf["key file<br/>4 lines of 16 hex digits"]
    ph["phrase<br/>canonical form,<br/>20 to 1000 code points"]
    salt["salt<br/>16 B, random, in the header"]
    a2["Argon2i<br/>2 GiB, 6 passes, 4 lanes<br/>with the word argon2id:<br/>Argon2id<br/>2 GiB, 1 pass, 4 lanes"]
    K["K<br/>32 B"]
    kf -- "32 bytes" --> K
    ph --> a2
    salt --> a2
    a2 -- "32 bytes" --> K

    subgraph underK["HMAC-SHA-256 under K: 3 calls"]
        direction TB
        m2["N tweak ‖ salt"]
        m3["N mac ‖ salt"]
        m4["N pad ‖ salt"]
    end
    K --> m2
    K --> m3
    K --> m4
    salt -.-> m2
    salt -.-> m3
    salt -.-> m4

    m2 -- "32 bytes" --> tk["K_tw<br/>tweak key"]
    m3 -- "32 bytes" --> mac["K_mac<br/>MAC key"]
    m4 -- "first byte" --> lm["λ<br/>mask of the length byte"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class kf,ph,salt src
    class a2,K,m2,m3,m4,tk,mac,lm once
```

The three keys, the salt and the nonce then make the tweaks, the blocks and the tag of the file:

```mermaid
flowchart TD
    salt["salt<br/>16 B, in the header"]
    nonce["nonce<br/>12 B, random, in the header"]
    tk["K_tw<br/>tweak key"]
    mac["K_mac<br/>MAC key"]
    lm["λ<br/>mask of the length byte"]

    subgraph underT["HMAC-SHA-256 under K_tw"]
        direction TB
        tm["N block ‖ salt ‖ i (1.2.0)<br/>N block ‖ i (1.0.0)<br/>i = block number, 8 bytes, most significant first<br/>one call per block"]
    end
    tk --> tm
    tm -- "32 bytes" --> D["T_i<br/>tweak of block i"]

    msg["message"] --> padn["padding"]
    lm --> padn
    padn --> mode["ChaCha20 under T_i,<br/>counter i, nonce"]
    D --> mode
    nonce --> mode
    mode --> body["c_0 … c_(n-1)"]
    body --> tag["tag<br/>HMAC under K_mac of header ‖ c_0 … c_(n-1)"]
    mac --> tag
    body --> cont["container<br/>header ‖ c_0 … c_(n-1) ‖ tag"]
    tag --> cont
    salt -. "format 1.2.0" .-> tm

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class salt,nonce,msg src
    class tk,mac,lm,padn,tag,cont once
    class tm,D,mode,body per
```

Grey is what comes in, blue is done once per file, amber for every block. The four kinds of HMAC message, byte for byte, with the name of format 1.2.0 (the name of format 1.0.0 has the same length):

```
under K                                                bytes      what is kept of the 32 bytes of output

 ┌────────────────────────────┬──────────┐
 │ "GroovyChaCha 1.2.0 tweak" │ salt     │                40      all 32: K_tw
 │ 24 bytes                   │ 16 bytes │
 └────────────────────────────┴──────────┘
 ┌──────────────────────────┬──────────┐
 │ "GroovyChaCha 1.2.0 mac" │ salt     │                  38      all 32: K_mac
 │ 22 bytes                 │ 16 bytes │
 └──────────────────────────┴──────────┘
 ┌──────────────────────────┬──────────┐
 │ "GroovyChaCha 1.2.0 pad" │ salt     │                  38      the first byte: λ
 │ 22 bytes                 │ 16 bytes │
 └──────────────────────────┴──────────┘

under K_tw, format 1.2.0

 ┌────────────────────────────┬──────────┬─────────────────────┐
 │ "GroovyChaCha 1.2.0 block" │ salt     │ block number i      │     48      all 32: T_i
 │ 24 bytes                   │ 16 bytes │ 8 bytes, big-endian │
 └────────────────────────────┴──────────┴─────────────────────┘

under K_tw, format 1.0.0

 ┌────────────────────────────┬─────────────────────┐
 │ "GroovyChaCha 1.0.0 block" │ block number i      │     32      all 32: T_i
 │ 24 bytes                   │ 8 bytes, big-endian │
 └────────────────────────────┴─────────────────────┘
```

The labels differ in the word after the name of the format, so the keys are outputs of one function under $K$ at different inputs, and every bit of $K$ and of the salt goes into every one of them. Every message is shorter than 56 bytes, so with the padding of SHA-256 it fills one block of 64 bytes, and every HMAC call here is two compressions once the key pads are absorbed. Why the function is HMAC-SHA-256, and the phrase and Argon2, are the subject of @part:security.

### The padding of the last block {#sec:vi-1-4}

The message is filled up to whole blocks before the first block is encrypted, with 1 to 32 bytes, so the last block holds 0 to 31 bytes of the message. The fill is random. The last byte says how many bytes of the last block are data:

```
the last block before encryption, with cnt bytes of data (0 ≤ cnt ≤ 31)

byte      0 ………………………… cnt-1  cnt …………………………… 30       31
         ┌──────────────────┬────────────────────┬─────────────┐
         │ data             │ random fill        │ length byte │
         │ cnt bytes        │ 31 - cnt bytes     │ 1 byte      │
         └──────────────────┴────────────────────┴─────────────┘
                             ╰ padding: 32 - cnt bytes, 1 to 32 ╯

the length byte    bit     7   6   5   4   3   2   1   0
                         ┌───┬───┬───┬───────────────────┐
                         │ r │ r │ r │        cnt        │      r: a random bit;  cnt: 0 to 31 in five bits
                         └───┴───┴───┴───────────────────┘
                   ⊕       λ, 8 bits: the first byte of HMAC under K with the label " pad"
```

| Message | Blocks | `cnt` | Padding |
|---|---|---|---|
| 0 bytes | 1 | 0 | 32 bytes: a whole block |
| 1 byte | 1 | 1 | 31 bytes |
| 31 bytes | 1 | 31 | 1 byte: the length byte alone |
| 32 bytes | 2 | 0 | 32 bytes: a whole block |
| 152 bytes (the message in `test/format-1.0.0/hello.bin`) | 5 | 24 | 8 bytes |

On decryption the tag is checked first; then the blocks are decrypted, the last byte is XORed with $\lambda$, its low five bits give `cnt`, and the 32 - `cnt` bytes of padding are wiped and cut off.

## The block: one ChaCha20 state {#sec:vi-2}

A block of data is 32 bytes; the ChaCha20 block function of [RFC 8439](#ref-rfc-8439), section 2.3, works on a state of 16 words of 32 bits, 64 bytes, written as four rows of four. For block $i$ the state is filled like this:

```
the ChaCha20 state of block i (numbers are words 0..15)

           column 0        column 1        column 2        column 3
   row 0    0 61707865      1 3320646e      2 79622d32      3 6b206574       constants: "expand 32-byte k"
   row 1    4 T_i 0..3      5 T_i 4..7      6 T_i 8..11     7 T_i 12..15     key: T_i, bytes 0..15
   row 2    8 T_i 16..19    9 T_i 20..23   10 T_i 24..27   11 T_i 28..31     key: T_i, bytes 16..31
   row 3   12 i mod 2^32   13 nonce 0..3   14 nonce 4..7   15 nonce 8..11    counter; nonce of the header
```

Every word is read from its four bytes least significant byte first (little-endian), whatever the byte order of the machine; the constants are the 16 bytes of the text `expand 32-byte k` read that way. Words 4 to 11 are the tweak $T_i$, the whole 32-byte output of one HMAC call. Word 12 is the counter, the block number $i$ modulo $2^{32}$. Words 13 to 15 are the 12 bytes of the nonce, the same for every block of the file.

The block function gives 64 bytes, the keystream block, word 0 first, each word written little-endian. The block of data meets only its first half:

```
            byte  0   1   2  …  31 │ 32  33  …  63
keystream block   k   k   k  …   k │  k   k  …   k      64 bytes: ChaCha20(T_i, i mod 2^32, nonce)
                  │   │   │      │ │
plaintext block   m   m   m  …   m │                    m_i, 32 bytes (padded)
                  ⊕   ⊕   ⊕      ⊕ │                    bytes 32 … 63 are not used
                  ─────────────────
ciphertext block  c   c   c  …   c                      c_i, 32 bytes
```

The steps that act on the block and on the state:

| Step | Touches | Moves bits? |
|---|---|---|
| `⊕ keystream` | every byte of the block, position for position | no |
| `a += b` | one word, by another word, modulo $2^{32}$ | carries move up inside the word |
| `d ^= a` | one word, by another word, bit for bit | no |
| `d <<<= r` | one word, rotated by a fixed $r$ | yes, inside its word |
| the final addition of the input state | every word, by the word at its place | carries move up inside the word |

The XOR of the block never moves a byte; only the rounds of ChaCha20 do (@sec:vi-6).

## The tweak $T_i$ {#sec:vi-3}


### How 32 bytes make the tweak of one block {#sec:vi-3-1}

One HMAC-SHA-256 call gives the 32 bytes of one tweak. In format 1.2.0 the message is the label, the salt of the file and the block number $i$; in format 1.0.0 it is the label and the block number. The first block is number 0.

```
HMAC message for block i, format 1.2.0          (48 bytes)

offset    0                            24             40                     48
         ┌────────────────────────────┬──────────────┬──────────────────────┐
         │ "GroovyChaCha 1.2.0 block" │ salt         │ block number i       │
         │ 24 bytes                   │ 16 bytes     │ 8 bytes, big-endian  │
         └────────────────────────────┴──────────────┴──────────────────────┘

HMAC message for block i, format 1.0.0          (32 bytes)

offset    0                            24                              32
         ┌────────────────────────────┬───────────────────────────────┐
         │ "GroovyChaCha 1.0.0 block" │ block number i                │
         │ 24 bytes                   │ 8 bytes, big-endian           │
         └────────────────────────────┴───────────────────────────────┘

output   bytes    0 ……………………………………………………………………………………… 31
                  T_i, the tweak of block i: the ChaCha20 key of block i
```

| Block $i$ | Last 8 bytes of the message | Tweak | Counter, word 12 |
|---|---|---|---|
| 0 | `00 00 00 00 00 00 00 00` | $T_0$, all 32 bytes of its output | 0 |
| 1 | `00 00 00 00 00 00 00 01` | $T_1$ | 1 |
| 259 | `00 00 00 00 00 00 01 03` | $T_{259}$ | 259 |
| $2^{32} - 1$ | `00 00 00 00 ff ff ff ff` | $T_{2^{32}-1}$ | $2^{32} - 1$ |
| $2^{32}$ | `00 00 00 01 00 00 00 00` | $T_{2^{32}}$ | 0 |

The block number goes into the HMAC message whole, as 8 bytes; the counter of the state holds its low 32 bits, so it wraps after $2^{32}$ blocks (128 GiB), while every block keeps its own tweak.

The HMAC key is the tweak key $K_{tw}$, 32 bytes, which is made from $K$ and the salt (@sec:vi-1-3). In format 1.2.0 the salt is in the message as well, so the tweaks of files with different salts are made from different messages, whatever their tweak keys; that is what gives format 1.2.0 its bounds for the files of many keys at once and of many key files ([@sec:an-3-2; @sec:an-3-3]). In format 1.0.0 the salt reaches the tweak through $K_{tw}$ only. SHA-256 has a 64-byte block, so $K_{tw}$ is zero-padded, XORed with the two HMAC pad constants and absorbed once when the cipher is set up; each block starts from a copy of those two states. A message of 48 bytes (format 1.2.0) or 32 bytes (format 1.0.0) plus the 9 bytes of padding and length fits one SHA-256 block, and so does the 32-byte inner digest, so one call is exactly two compressions.

```mermaid
flowchart LR
    K["K_tw<br/>32 B, zero-padded to 64 B"]
    K --> ip["K_tw ⊕ 0x36 × 64"] --> inner["SHA-256 state <i>inner</i><br/>computed once per file"]
    K --> op["K_tw ⊕ 0x5c × 64"] --> outer["SHA-256 state <i>outer</i><br/>computed once per file"]
    inner -. "copy" .-> a["absorb 48-byte message (1.2.0)<br/>or 32-byte message (1.0.0)<br/>1 compression"]
    a --> dg["32-byte inner digest"]
    outer -. "copy" .-> b["absorb inner digest<br/>1 compression"]
    dg --> b
    b --> out["32 bytes<br/>T_i"]
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class K,ip,op,inner,outer once
    class a,dg,b,out per
```

Blue is done once per file, amber once per block. The cipher computes the tweaks of eight blocks, then runs the ChaCha20 block function for those eight blocks in one call (`crypt` in `src/groovychacha_cipher.cpp`).

### Where the tweak bytes land: the key of the block {#sec:vi-3-2}

The 32 bytes of $T_i$ are the key of the ChaCha20 block function for block $i$: words 4 to 11 of its state, four bytes to a word, little-endian (@sec:vi-2). The tweak is not XORed onto the data; it reaches the data only through the keystream.

```
T_i       byte    0  1  2  3 │ 4  5  6  7 │ … │ 28 29 30 31
                  ───────────┼────────────┼───┼────────────
state     word         4     │     5      │ … │     11
                  (byte 0 is the least significant byte of word 4)
```

Encryption, blocks 0 and 1, each with its own tweak:

```mermaid
flowchart LR
    h0["HMAC under K_tw<br/>of block number 0"] --> t0["T_0<br/>32 B"]
    h1["HMAC under K_tw<br/>of block number 1"] --> t1["T_1<br/>32 B"]
    n["nonce"] --> g0
    n --> g1
    t0 --> g0["ChaCha20<br/>counter 0"]
    t1 --> g1["ChaCha20<br/>counter 1"]
    g0 -- "first 32 B" --> x0(("⊕"))
    m0["m_0"] --> x0
    x0 --> c0["c_0"]
    g1 -- "first 32 B" --> x1(("⊕"))
    m1["m_1"] --> x1
    x1 --> c1["c_1"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    classDef per fill:#fef3c7,stroke:#b45309
    class g0,g1 core
    class n,m0,m1,x0,x1,c0,c1 tweak
    class h0,h1,t0,t1 per
```

Decryption of block $i$ needs $c_i$, $T_i$, $i$ and the nonce, and is the same operation:

```
encryption    c_i  =  m_i ⊕ ChaCha20( T_i, i mod 2^32, nonce )[0..31]
decryption    m_i  =  c_i ⊕ ChaCha20( T_i, i mod 2^32, nonce )[0..31]
```

A block's own $T_i$ is used for that block alone; the salt in the tweak key makes the tweaks of a file depend on the salt of that file.

Because the tweak is the key, someone who knows the plaintext sees the first 32 bytes of one keystream block of each $T_i$, at one counter and nonce, and never a $T_i$ itself; no two blocks give him keystream of the same key. A search for one $T_i$ takes about $2^{256}$ block functions and opens no other block. What this buys is in [@sec:an-3; @sec:an-7-1].

### What is fixed per file and what changes per block {#sec:vi-3-3}

```mermaid
flowchart LR
    subgraph file["computed once per file"]
        direction TB
        tk["K_tw, 32 B"]
        mk["K_mac, 32 B"]
        lm["λ, 1 B"]
        nc["nonce, 12 B<br/>from the header"]
        sl["salt, 16 B<br/>from the header"]
        tk --> H["HMAC pad states<br/>2 compressions"]
    end
    subgraph blk["computed for every block i"]
        direction TB
        idx["block number i"] --> Tm["48-byte message (1.2.0),<br/>32-byte message (1.0.0)"]
        Tm --> T["T_i, 32 B<br/>1 HMAC call"]
        idx --> ctr["counter i mod 2^32"]
    end
    H --> Tm
    sl -. "format 1.2.0" .-> Tm
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class tk,mk,lm,nc,sl,H once
    class idx,Tm,T,ctr per
```

| | Fixed for | Changes with |
|---|---|---|
| $K$ | the key file; with a phrase, the file | the salt, with a phrase |
| $K_{tw}$, $K_{mac}$, $\lambda$ | the file | the salt |
| the nonce | the file | drawn at random for every file |
| $T_i$ | the block | the block number and the salt: through $K_{tw}$ in formats 1.2.0 and 1.0.0, and in format 1.2.0 also in its message |
| the counter | the block | the block number, modulo $2^{32}$ |

## One block through ChaCha20 with the tweak {#sec:vi-4}

Colours: blue for the data and the XOR, red for the rounds of ChaCha20, grey for the inputs of the state.

```mermaid
flowchart TD
    t1["T_i<br/>tweak, 32 B"]
    ctr["counter<br/>i mod 2^32"]
    nc["nonce<br/>12 B, from the header"]
    cst["constants<br/>expand 32-byte k"]
    st["state, 16 words<br/>constants ‖ T_i ‖ counter ‖ nonce"]

    subgraph CC["ChaCha20 block function"]
        R1["double round 1<br/>column round, diagonal round"]
        R2["double round 2 … double round 10<br/>the same"]
        AD["+ input state<br/>word by word"]
        R1 --> R2 --> AD
    end

    ks["keystream block, 64 B"]
    half["first 32 B"]
    m["m_i<br/>plaintext block, 32 B"]
    X1(("⊕"))
    ci["c_i<br/>ciphertext block, 32 B"]

    cst --> st
    t1 --> st
    ctr --> st
    nc --> st
    st --> R1
    st -.-> AD
    AD --> ks --> half --> X1
    m --> X1
    X1 --> ci

    classDef core fill:#fecaca,stroke:#b91c1c
    classDef data fill:#bfdbfe,stroke:#1d4ed8
    classDef key fill:#e5e7eb,stroke:#374151
    class R1,R2,AD core
    class m,X1,ci data
    class t1,ctr,nc,cst,st,ks,half key
```

Seen as a stack, from top to bottom:

```
           constants                           fixed, public
           T_i            ──┐
                            ├── the state       secret, this block only
           i mod 2^32,    ──┘                   in the file: the position of the block
           nonce                                in the file: the header
        double round 1 … double round 10        20 rounds, 80 quarter rounds
           + input state                        word by word
           = keystream block, 64 B              secret; bytes 0 … 31 used
           ⊕ m_i                                known to whoever knows the plaintext
           = c_i                                visible
```

The XOR with the plaintext is the only step outside ChaCha20. Decryption is the same operation: the keystream is XORed onto $c_i$ and gives $m_i$. In the code the tweaks of up to eight blocks are computed, `chacha20_blocks` runs their block functions, and the first 32 bytes of each keystream block are XORed onto the data (`crypt` in `src/groovychacha_cipher.cpp`).

## Following one plaintext byte {#sec:vi-5}

Start with byte 0 of block $i$ and ask which bytes depend on it. The plaintext does not go into ChaCha20: the keystream of block $i$ is made from $T_i$, the counter and the nonce alone. A plaintext byte is XORed with the one keystream byte at its position, and that is all it meets.

```
            byte      0   1   2   3   4   …  31
plaintext             #   .   .   .   .   …   .      the byte followed: byte 0 of m_i
keystream             .   .   .   .   .   …   .      does not depend on m_i
                      ───────────────────────────
ciphertext            #   .   .   .   .   …   .      byte 0 of c_i only

   bytes              1
```

There is no diffusion inside a block: byte $n$ of $c_i$ depends on byte $n$ of $m_i$ and byte $n$ of the keystream, and bit $q$ of it on bit $q$ of each. Starting from any other byte gives the same count, 1. Every keystream byte depends on every bit of $T_i$, of the counter and of the nonce through the 20 rounds (@sec:vi-6).

Across blocks there is no chain:

```
encryption: one changed byte of m_i

block              i-1       i         i+1       i+2       …
ciphertext         .         one byte  .         .         .      the same byte of c_i, the same bits flipped;
                                                                  no other block changes

decryption: one changed bit of c_i (the tag check rejects it before any block is decrypted: error 13)

block              i-1       i         i+1       i+2       …
plaintext          .         one bit   .         .         .      the same bit of m_i flipped; nothing else
```

A flipped ciphertext bit flips the same plaintext bit, as in any stream cipher; the tag over the header and every block, checked before anything is decrypted, is what refuses a changed file. `test_primitives` checks that one changed key bit changes between 192 and 320 of the 512 bits of a keystream block.

For an attacker these facts mean that a change of the ciphertext is a change of the plaintext that he can aim: he flips the bits that he chooses, and where he knows a plaintext block he can put any block in its place, $c_i' = c_i \oplus m_i \oplus m_i'$. The tag is the only guard against that, and making a changed file pass it is one success in $2^{256}$ tries ([@sec:an-7-3; @sec:an-8]).

## Inside the ChaCha20 box {#sec:vi-6}

The red box of @sec:vi-4 is the diagram below: the block function of [RFC 8439](#ref-rfc-8439), section 2.3. There is no key schedule: the key, $T_i$, goes into the state as it is. Two implementations give the same bytes. The portable code runs one block at a time on 16 words of 32 bits. Where the build has it (the CMake option `GROOVYCHACHA_SIMD`, on by default) and the CPU can run it, the vector code runs, chosen at run time: AVX2 on x86-64, eight blocks at once, one block in each 32-bit lane of a register, each lane with its own key and counter; NEON on arm64, four blocks at once. The cipher hands it the blocks eight at a time and runs the rest on the portable code. Both use only additions, XORs and fixed rotations: no branch and no memory address depends on the key or the data. The picture is the same; only the order of evaluation differs.

```mermaid
flowchart TD
    subgraph setup["the state, for every block"]
        direction TB
        c["constants<br/>61707865 3320646e 79622d32 6b206574"] --> s["s: 16 words<br/>words 0..3 constants, 4..11 T_i,<br/>12 counter, 13..15 nonce"]
        t["T_i &nbsp; 32 bytes"] --> s
        n["counter, nonce"] --> s
    end
    subgraph word["per 32-byte block"]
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

Ten double rounds are 20 rounds, 80 quarter rounds. Then the input state $s$ is added to the result word by word, and the 16 words are written out least significant byte first: word 0 is bytes 0 to 3 of the keystream block, word 15 bytes 60 to 63. A block of data uses bytes 0 to 31, words 0 to 7. The code is `block` and `chacha20_quarter_round` in `src/chacha20.cpp` and `src/chacha20.h`; `test_primitives` checks it against the quarter round, block function and encryption vectors of RFC 8439, on both implementations.

A quarter round changes each of its four words twice and lets every one of them affect all four. A column round mixes the words of each column, and the diagonal round after it brings one word of every column together, so after two rounds every word of the state depends on all sixteen. After 20 rounds every keystream bit depends on every bit of $T_i$, of the counter and of the nonce; the test of @sec:vi-5 measures it for the key bits. The published attacks on ChaCha reach 7.5 of the 20 rounds, and they need many keystream blocks of one key; what is known about ChaCha20 is in @sec:an-10.

## Work per block and per file {#sec:vi-7}

Counted from the code, for encryption and for decryption alike, and the same in formats 1.2.0 and 1.0.0 (format 1.3.0: @sec:vi-8-7):

```
per 32-byte block
  ChaCha20 block functions   ████            1      (20 rounds, 80 quarter rounds; 64 bytes out, 32 used)
  SHA-256 compressions       ██████████      2.5    (2 for the tweak: one HMAC call, a 48-byte or 32-byte message;
                                                     0.5 for the tag: 32 of the 64 bytes of a block of SHA-256)
  32-byte XORs               ████            1      (the keystream onto the block)

per file, before the first block
  SHA-256 compressions under K         8    (2 for the key pads of K, 2 for each of K_tw, K_mac, λ)
  SHA-256 compressions for K_tw        2    (the inner and the outer key pad, kept for every block)
  with a phrase: Argon2               6 · 2^21 block compressions over 2 GiB with Argon2i,
                                      2^21 with Argon2id

per file, after the last block
  SHA-256 compressions for the tag    2 for the key pads of K_mac, ⌈(45 + 32n)/64⌉ for header
                                      and ciphertext, 1 for the outer hash
```

One bar cell is a quarter of an operation. The tweak message is the 24-byte label, in format 1.2.0 the 16-byte salt, and the 8-byte block number: 48 bytes in format 1.2.0, 32 in format 1.0.0; with the 9 bytes of SHA-256 padding and length either fits one 64-byte block, so the inner hash is one compression and the outer hash, over the 32-byte inner digest, one more. A quarter round is 4 additions, 4 XORs and 4 rotations of 32-bit words, so one block function is 320 of each and 16 additions of the input state. A file of $n$ blocks takes $n$ ChaCha20 block functions and

$$13 + 2n + \lceil (45 + 32n)/64\rceil$$

compressions of SHA-256:

| File | Blocks $n$ | ChaCha20 block functions | SHA-256 compressions |
|---|---|---|---|
| the smallest, 100 bytes | 1 | 1 | 17 |
| `test/format-1.2.0/hello.bin` or `test/format-1.0.0/hello.bin`, 228 bytes | 5 | 5 | 27 |
| 1 MiB of message | 32769 | 32769 | 81937 |

The compressions per block tend to 2.5: SHA-256 does more of the work than ChaCha20 does.

A guess of $K$ against the smallest file takes 9 of the 17 compressions (the MAC key and the tag) and no ChaCha20 block function at all (@sec:an-5-6).

Measured with a key file on one core of an Intel Core Ultra 7 265 under Linux, program 1.0.0, the build of the `ci` preset, best of three: 16 MiB take 0.41 s to encrypt and 0.40 s to decrypt, about 41 MB/s, and 0.38 s and 0.37 s, about 45 MB/s, with the portable ChaCha20 code (`-DGROOVYCHACHA_SIMD=OFF`); 1 MiB takes 0.036 s to encrypt and 0.038 s to decrypt. The HMAC-SHA-256 of every block, two compressions, sets the speed, so the vector code does not make the program faster. Formats 1.2.0 and 1.0.0 run at about the same speed, since a tweak is two compressions in each: release 1.3.0, which writes formats 1.3.0, 1.2.0 and 1.0.0, built and measured the same way, takes 0.391 s to encrypt and 0.382 s to decrypt 16 MiB in format 1.2.0, and 0.405 s and 0.398 s in format 1.0.0. The program that writes format 1.4.0 decrypts 16 MiB of format 1.2.0 in 0.317 s and of format 1.0.0 in 0.328 s. The ChaCha20 keystream alone, the info line of `test_primitives` on the same machine, runs at 667 MB/s with the portable code and 3011 MB/s with AVX2. A phrase adds about 7.7 s with Argon2i and about 1.8 s with Argon2id; the peak memory with a phrase is 2.0 GiB.

## Format 1.3.0: three streams on a block of 64 bytes {#sec:vi-8}

Format 1.3.0 keeps the plan of the formats above: every block has keys of its own, made with HMAC from a key of the file, and ChaCha20 makes the keystream. It differs in four things. $K$ has 512 bits, and every HMAC is HMAC-SHA-512. A block has 64 bytes. Every block is XORed with three whole keystream blocks, one of each of three streams A, B and C, each with a nonce of its own and a key of its own for that block. And the tweak key takes the three nonces as well as the salt. This section draws what differs, in the order of [@sec:vi-1; to @sec:vi-7]; what it does not draw is as drawn there. The blocks of 64 bytes are numbered $j$ here, the first being number 0.

### The container {#sec:vi-8-1}

```
offset  0      4      8        40       52       64       76
        ┌──────┬──────┬────────┬────────┬────────┬────────┬────────┬───┬──────────┬────────────────┐
        │ G C  │ logm │  salt  │nonce A │nonce B │nonce C │  c_0   │ … │ c_(n-1)  │      tag       │
        │01 30 │ t p v│  32 B  │  12 B  │  12 B  │  12 B  │  64 B  │   │   64 B   │      64 B      │
        └──────┴──────┴────────┴────────┴────────┴────────┴────────┴───┴──────────┴────────────────┘
                        │         │        │        │
                        │         └────────┴────────┴── each goes into the ChaCha20 state of its stream,
                        │                               and all three into the tweak key
                        └── goes into every key
```

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 4 | magic | `47 43 01 30`: `G`, `C`, 1, 0x30 |
| 4 | 4 | KDF bytes | as in the other formats (@sec:vi-1-1) |
| 8 | 32 | salt | random |
| 40 | 12 | nonce A | random; the nonce of stream A in every block of the file |
| 52 | 12 | nonce B | random; the nonce of stream B |
| 64 | 12 | nonce C | random; the nonce of stream C |
| 76 | 64 for each block | $c_0 \dots c_{n-1}$ | the ciphertext blocks, $n \ge 1$ |
| after the last block | 64 | tag | HMAC-SHA-512 under the MAC key over every byte before it |

The header is 76 bytes. A message of $b$ bytes has $n = \lfloor b/64 \rfloor + 1$ blocks, so its container is $76 + 64n + 64$ bytes:

| Message | Blocks $n$ | Container |
|---|---|---|
| 0 to 63 bytes | 1 | 76 + 64 + 64 = 204 bytes, the smallest |
| 152 bytes (the message in `test/format-1.3.0/hello.bin`) | 3 | 76 + 192 + 64 = 332 bytes |
| 1 MiB = 1048576 bytes | 16385 | 76 + 1048640 + 64 = 1048780 bytes |

Salt and nonces are drawn at random inside the sealing routine for every file; an all-zero salt or nonce, or two equal nonces, is error 14. The KDF bytes, and the two sets of them that decryption accepts, are those of @sec:vi-1-1. The e-mail form is that of @sec:vi-1-2, with the tag lines `GroovyChaCha 1.3.0`; the smallest container gives 274 characters, `test/format-1.3.0/hello.bin` 444.

### From the key file or the phrase to the keys {#sec:vi-8-2}

Both ways in end in the same 64 bytes $K$. A key file holds them as eight lines of 16 hexadecimal digits. A phrase goes through Argon2 as in @sec:vi-1-3, with the salt of 32 bytes, and the 64 bytes of its output are $K$. HMAC-SHA-512 under $K$ of a label and the salt, and for the tweak key the three nonces as well, gives the tweak key, the MAC key and the mask of the length byte; HMAC-SHA-512 under the tweak key gives the keys of the blocks. N is `GroovyChaCha 1.3.0` below. There is no cipher key of the file: the keys of a block are its ChaCha20 keys.

```mermaid
flowchart TD
    kf["key file<br/>8 lines of 16 hex digits"]
    ph["phrase<br/>canonical form,<br/>20 to 1000 code points"]
    salt["salt<br/>32 B, random, in the header"]
    nonces["nonce A, nonce B, nonce C<br/>12 B each, random, in the header"]
    a2["Argon2i<br/>2 GiB, 6 passes, 4 lanes<br/>with the word argon2id:<br/>Argon2id<br/>2 GiB, 1 pass, 4 lanes"]
    K["K<br/>64 B"]
    kf -- "64 bytes" --> K
    ph --> a2
    salt --> a2
    a2 -- "64 bytes" --> K

    subgraph underK["HMAC-SHA-512 under K: 3 calls"]
        direction TB
        m2["N tweak ‖ salt ‖ nonce A ‖ nonce B ‖ nonce C"]
        m3["N mac ‖ salt"]
        m4["N pad ‖ salt"]
    end
    K --> m2
    K --> m3
    K --> m4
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
    class kf,ph,salt,nonces src
    class a2,K,m2,m3,m4,tk,mac,lm once
```

The tweak key and the salt then make the three keys of every block:

```mermaid
flowchart TD
    tk["K_tw<br/>tweak key"]
    salt["salt<br/>32 B, in the header"]

    subgraph underT["HMAC-SHA-512 under K_tw"]
        direction TB
        tab["N block AB ‖ salt ‖ j<br/>j = block number, 8 bytes,<br/>most significant first<br/>one call per block"]
        tc["N block C ‖ salt ‖ k<br/>k = j / 2 rounded down, 8 bytes<br/>one call per pair of blocks"]
    end
    tk --> tab
    tk --> tc
    salt -.-> tab
    salt -.-> tc
    tab -- "64 bytes" --> DAB["T_j^A: the first 32 B<br/>T_j^B: the last 32 B"]
    tc -- "64 bytes: U_k" --> DC["T_j^C: the first 32 B of U_k<br/>if j is even, the last 32 B<br/>if j is odd"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class salt src
    class tk once
    class tab,tc,DAB,DC per
```

and with the three nonces, the mask and the MAC key they make the blocks and the tag of the file:

```mermaid
flowchart TD
    lm["λ<br/>mask of the length byte"]
    DAB["T_j^A, T_j^B<br/>keys A and B of block j"]
    DC["T_j^C<br/>key C of block j"]
    nonces["nonce A, nonce B, nonce C<br/>12 B each, in the header"]
    mac["K_mac<br/>MAC key"]

    msg["message"] --> padn["padding"]
    lm --> padn
    padn --> mode["three ChaCha20 streams<br/>under T_j^A, T_j^B, T_j^C,<br/>counter j, nonces A, B, C"]
    DAB --> mode
    DC --> mode
    nonces --> mode
    mode --> body["c_0 … c_(n-1)"]
    body --> tag["tag<br/>HMAC-SHA-512 under K_mac<br/>of header ‖ c_0 … c_(n-1)"]
    mac --> tag
    body --> cont["container<br/>header ‖ c_0 … c_(n-1) ‖ tag"]
    tag --> cont

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class nonces,msg src
    class mac,lm,padn,tag,cont once
    class DAB,DC,mode,body per
```

Grey is what comes in, blue is done once per file, amber for every block or pair of blocks. The five kinds of HMAC message, byte for byte:

```
under K                                                                           bytes     what is kept of the 64 bytes of output

 ┌────────────────────────────┬──────────┬──────────┬──────────┬──────────┐
 │ "GroovyChaCha 1.3.0 tweak" │ salt     │ nonce A  │ nonce B  │ nonce C  │        92       all 64: K_tw
 │ 24 bytes                   │ 32 bytes │ 12 bytes │ 12 bytes │ 12 bytes │
 └────────────────────────────┴──────────┴──────────┴──────────┴──────────┘
 ┌──────────────────────────┬──────────┐
 │ "GroovyChaCha 1.3.0 mac" │ salt     │                                           54       all 64: K_mac
 │ 22 bytes                 │ 32 bytes │
 └──────────────────────────┴──────────┘
 ┌──────────────────────────┬──────────┐
 │ "GroovyChaCha 1.3.0 pad" │ salt     │                                           54       the first byte: λ
 │ 22 bytes                 │ 32 bytes │
 └──────────────────────────┴──────────┘

under K_tw

 ┌───────────────────────────────┬──────────┬─────────────────────┐
 │ "GroovyChaCha 1.3.0 block AB" │ salt     │ block number j      │                67       bytes 0..31: T_j^A, 32..63: T_j^B
 │ 27 bytes                      │ 32 bytes │ 8 bytes, big-endian │
 └───────────────────────────────┴──────────┴─────────────────────┘
 ┌──────────────────────────────┬──────────┬─────────────────────┐
 │ "GroovyChaCha 1.3.0 block C" │ salt     │ pair number k       │                 66       U_k: bytes 0..31: T_2k^C, 32..63: T_2k+1^C
 │ 26 bytes                     │ 32 bytes │ 8 bytes, big-endian │
 └──────────────────────────────┴──────────┴─────────────────────┘
```

The labels differ in the words after the name of the format, so the keys are outputs of one function under $K$, or under $K_{tw}$, at different inputs. Every bit of $K$ and of the salt goes into every one of them, and every bit of the three nonces goes into the tweak key and through it into every key of a block. $K$, $K_{tw}$ and $K_{mac}$ have 64 bytes, half a block of SHA-512, so HMAC uses them as they are. Every message has at most 92 bytes, and with the padding of SHA-512 it fits one block of 128 bytes, so every HMAC call here is two compressions once the key pads are absorbed. Why the function is HMAC-SHA-512 is in @sec:an-5-7.

### The padding of the last block {#sec:vi-8-3}

The message is filled up to whole blocks of 64 bytes, with 1 to 64 bytes, so the last block holds 0 to 63 bytes of the message. The fill is random. The last byte says how many bytes of the last block are data, in six bits:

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
| 152 bytes (the message in `test/format-1.3.0/hello.bin`) | 3 | 24 | 40 bytes |

On decryption the tag is checked first; then the blocks are decrypted, the last byte is XORed with $\lambda$, its low six bits give `cnt`, and the 64 - `cnt` bytes of padding are wiped and cut off.

### The keys of a block {#sec:vi-8-4}

Every block has three keys of 32 bytes, one for each stream. One HMAC-SHA-512 call under $K_{tw}$ of the label `GroovyChaCha 1.3.0 block AB`, the salt and the block number $j$ gives 64 bytes: the first 32 are key A of block $j$, $T_j^A$, the last 32 key B, $T_j^B$. One call of the label `GroovyChaCha 1.3.0 block C`, the salt and the pair number $k = \lfloor j/2 \rfloor$ gives 64 bytes, $U_k$: the first 32 are key C of block $2k$, the last 32 key C of block $2k+1$. Every output is used whole, and every key for one block.

| Block $j$ | Last 8 bytes of the message for keys A and B | Keys A and B | Pair $k$ | Key C | Counter, word 12 |
|---|---|---|---|---|---|
| 0 | `00 00 00 00 00 00 00 00` | the two halves of the output for 0 | 0 | the first half of $U_0$ | 0 |
| 1 | `00 00 00 00 00 00 00 01` | the two halves of the output for 1 | 0 | the last half of $U_0$ | 1 |
| 258 | `00 00 00 00 00 00 01 02` | the two halves of the output for 258 | 129 | the first half of $U_{129}$ | 258 |
| 259 | `00 00 00 00 00 00 01 03` | the two halves of the output for 259 | 129 | the last half of $U_{129}$ | 259 |
| $2^{32}$ | `00 00 00 01 00 00 00 00` | the two halves of the output for $2^{32}$ | $2^{31}$ | the first half of $U_{2^{31}}$ | 0 |

The block number goes into the message whole, as 8 bytes, and so does the pair number; the counter of every stream holds the low 32 bits of the block number, so it wraps after $2^{32}$ blocks (256 GiB), while every block keeps its own keys.

```mermaid
flowchart LR
    K["K_tw<br/>64 B, zero-padded to 128 B"]
    K --> ip["K_tw ⊕ 0x36 × 128"] --> inner["SHA-512 state <i>inner</i><br/>computed once per file"]
    K --> op["K_tw ⊕ 0x5c × 128"] --> outer["SHA-512 state <i>outer</i><br/>computed once per file"]
    inner -. "copy" .-> a["absorb 67-byte message (block AB)<br/>or 66-byte message (block C)<br/>1 compression"]
    a --> dg["64-byte inner digest"]
    outer -. "copy" .-> b["absorb inner digest<br/>1 compression"]
    dg --> b
    b --> out["64 bytes<br/>T_j^A ‖ T_j^B, or U_k"]
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class K,ip,op,inner,outer once
    class a,dg,b,out per
```

A message of 67 or 66 bytes with the 17 bytes of padding and length fits one block of SHA-512, and so does the inner digest of 64 bytes, so one call is two compressions. A pair of blocks takes three calls, two for keys A and B and one for key C: three compressions a block. The cipher takes the blocks in runs of up to eight and makes the output for key C once for the two blocks of a pair, when the first of them comes (`crypt` in `src/groovychacha_cipher.cpp`).

### One block through three streams {#sec:vi-8-5}

The state of every stream is that of @sec:vi-2 with a key and a nonce of its own: words 4 to 11 are $T_j^A$, $T_j^B$ or $T_j^C$, word 12 is the counter $j \bmod 2^{32}$, the same in the three, and words 13 to 15 are nonce A, B or C. All 64 bytes of each keystream block meet the block of data (A, B and C below are bytes of the keystreams of streams A, B and C):

```
            byte  0   1   2  …  63
keystream A       A   A   A  …   A      64 bytes: ChaCha20(T_j^A, j mod 2^32, nonce A)
keystream B       B   B   B  …   B      64 bytes: ChaCha20(T_j^B, j mod 2^32, nonce B)
keystream C       C   C   C  …   C      64 bytes: ChaCha20(T_j^C, j mod 2^32, nonce C)
plaintext block   m   m   m  …   m      m_j, 64 bytes (padded)
                  ⊕   ⊕   ⊕      ⊕      the four bytes at a position are XORed
                  ─────────────────
ciphertext block  c   c   c  …   c      c_j, 64 bytes
```

```mermaid
flowchart TD
    ta["T_j^A<br/>key A, 32 B"] --> sa["state of stream A<br/>constants ‖ T_j^A ‖ j mod 2^32 ‖ nonce A"]
    tb["T_j^B<br/>key B, 32 B"] --> sb["state of stream B<br/>constants ‖ T_j^B ‖ j mod 2^32 ‖ nonce B"]
    tc["T_j^C<br/>key C, 32 B"] --> sc["state of stream C<br/>constants ‖ T_j^C ‖ j mod 2^32 ‖ nonce C"]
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

Encryption and decryption are the same operation:

```
encryption    c_j  =  m_j  ⊕  ChaCha20( T_j^A, j mod 2^32, nonce A )
                           ⊕  ChaCha20( T_j^B, j mod 2^32, nonce B )
                           ⊕  ChaCha20( T_j^C, j mod 2^32, nonce C )
decryption    m_j  =  c_j ⊕ the same three keystream blocks
```

Someone who knows the plaintext of a block sees the XOR of its three keystream blocks, $m_j \oplus c_j$, and no keystream block alone. Three keys of 256 bits stand behind 512 bits, so about $2^{256}$ triples of keys fit a known block, the true one among them, and nothing tells them apart; and every key is used for one block only. In the code the keys of up to eight blocks are made, `chacha20_blocks` runs the block functions of each stream for those blocks in one call, and the three keystream blocks are XORed onto each block. What this buys is in [@sec:an-3-4; @sec:an-7-7].

### Following one plaintext byte {#sec:vi-8-6}

It goes as in @sec:vi-5. The keystreams are made without the plaintext, so byte $n$ of $c_j$ depends on byte $n$ of $m_j$ and on byte $n$ of each of the three keystream blocks, and on nothing else; there is no diffusion inside a block and no chain across blocks. A flipped ciphertext bit flips the same plaintext bit. The tag, 64 bytes of HMAC-SHA-512 over the header and every block, checked before anything is decrypted, is what refuses a changed file: making a changed file pass it is one success in $2^{512}$ tries (@sec:an-5-7).

### Work per block and per file {#sec:vi-8-7}

Counted from the code, for encryption and for decryption alike:

```
per 64-byte block
  ChaCha20 block functions   ████████████    3      (one for each stream; 64 bytes out, all used)
  SHA-512 compressions       ██████████████  3.5    (2 for keys A and B: one HMAC call, a 67-byte message;
                                                     1 for key C: one HMAC call, a 66-byte message, for two blocks;
                                                     0.5 for the tag: 64 of the 128 bytes of a block of SHA-512)
  64-byte XORs               ████████████    3      (the three keystream blocks onto the block)

per file, before the first block
  SHA-512 compressions under K         8    (2 for the key pads of K, 2 for each of K_tw, K_mac, λ)
  SHA-512 compressions for K_tw        2    (the inner and the outer key pad, kept for every block)
  with a phrase: Argon2               as in the formats of 256 bits, with 64 bytes of output

per file, after the last block
  SHA-512 compressions for the tag    2 for the key pads of K_mac, ⌈(93 + 64n)/128⌉ for header
                                      and ciphertext, 1 for the outer hash
```

One bar cell is a quarter of an operation. A file of $n$ blocks takes $3n$ ChaCha20 block functions and

$$13 + 2n + 2\lceil n/2\rceil + \lceil (93 + 64n)/128\rceil$$

compressions of SHA-512:

| File | Blocks $n$ | ChaCha20 block functions | SHA-512 compressions |
|---|---|---|---|
| the smallest, 204 bytes | 1 | 3 | 19 |
| `test/format-1.3.0/hello.bin`, 332 bytes | 3 | 9 | 26 |
| 1 MiB of message | 16385 | 49155 | 57363 |

The compressions per block tend to 3.5, each over 128 bytes, beside three block functions. A guess of $K$ against the smallest file takes 9 of the 19 compressions (the MAC key and the tag) and no ChaCha20 block function at all (@sec:an-5-7).

Measured with a key file on one core of an Intel Core Ultra 7 265 under Linux, with release 1.3.0, which writes formats 1.3.0, 1.2.0 and 1.0.0, the build of the `ci` preset, best of three: 16 MiB take 0.448 s to encrypt and 0.441 s to decrypt in format 1.3.0, about 37 MB/s, and 0.404 s and 0.397 s, about 42 MB/s, with the portable ChaCha20 code; 1 MiB takes 0.035 s to encrypt and 0.034 s to decrypt. The compressions of SHA-512 set the speed, as those of SHA-256 do in @sec:vi-7, and format 1.3.0 takes about 10 to 15% longer than formats 1.2.0 and 1.0.0. A phrase costs what it costs there: Argon2 takes as long for 64 bytes of output as for 32. The program that writes format 1.4.0 decrypts 16 MiB of format 1.3.0 in 0.341 s.

## Format 1.4.0: three streams on a segment of $2^n$ blocks {#sec:vi-9}

Format 1.4.0 is format 1.3.0 with one triple of keys for every *segment* of $2^n$ blocks, where format 1.3.0 has one for every block. $n$ is a byte of the header, from 0 to 16: the program writes 8 at the level `medium`, which it takes when nothing asks, 5 at `high` and 0 at `max`, and reads any $n$ from 0 to 16. $K$, the salt, the three nonces, the MAC key, the mask of the length byte, the padding, the tag and the three streams are those of @sec:vi-8, with the name `GroovyChaCha 1.4.0` in the labels. This section draws what differs. Block $j$ lies in segment $s = \lfloor j/2^n \rfloor$, the first segment being number 0, and the last segment of a file may have fewer blocks.

| Level | $n$ | Blocks of a segment | Bytes of a segment |
|---|---|---|---|
| `max` | 0 | 1 | 64 |
| `high` | 5 | 32 | 2 KiB |
| `medium`, the default | 8 | 256 | 16 KiB |
| none: read only | 0 to 16 | up to 65536 | up to 4 MiB |


### The container {#sec:vi-9-1}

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

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 4 | magic | `47 43 01 40`: `G`, `C`, 1, 0x40 |
| 4 | 4 | KDF bytes | as in the other formats (@sec:vi-1-1) |
| 8 | 1 | $n$ | 0 to 16: a segment has $2^n$ blocks; 8, 5 or 0 in a file that the program writes. A file with an $n$ above 16 is refused (error 13) before any key is derived |
| 9 | 32 | salt | random |
| 41 | 12 | nonce A | random; the nonce of stream A in every block of the file |
| 53 | 12 | nonce B | random; the nonce of stream B |
| 65 | 12 | nonce C | random; the nonce of stream C |
| 77 | 64 for each block | $c_0 \dots c_{N-1}$ | the ciphertext blocks, $N \ge 1$ |
| after the last block | 64 | tag | HMAC-SHA-512 under the MAC key over every byte before it, $n$ included |

The header is 77 bytes. A message of $b$ bytes has $N = \lfloor b/64 \rfloor + 1$ blocks in $\lceil N/2^n \rceil$ segments, so its container is $77 + 64N + 64$ bytes:

| Message | Blocks $N$ | Segments at `medium`, `high`, `max` | Container |
|---|---|---|---|
| 0 to 63 bytes | 1 | 1, 1, 1 | 77 + 64 + 64 = 205 bytes, the smallest |
| 152 bytes (the message in `test/format-1.4.0/hello.bin`) | 3 | 1, 1, 3 | 77 + 192 + 64 = 333 bytes |
| 19150 bytes (`test/format-1.4.0/segments.txt`) | 300 | 2, 10, 300 | 77 + 19200 + 64 = 19341 bytes |
| 1 MiB = 1048576 bytes | 16385 | 65, 513, 16385 | 77 + 1048640 + 64 = 1048781 bytes |

The size of a container does not depend on $n$. The e-mail form is that of @sec:vi-1-2, with the tag lines `GroovyChaCha 1.4.0`; the smallest container gives 275 characters, `test/format-1.4.0/hello.bin` 446.


### From the key file or the phrase to the keys {#sec:vi-9-2}

$K$ is made as in @sec:vi-8-2, and so are the MAC key and the mask, with the name `GroovyChaCha 1.4.0`. Two things differ: the byte $n$ goes into the message of the tweak key, after the label, and HMAC-SHA-512 under the tweak key gives the keys of the segments in the place of those of the blocks. N is `GroovyChaCha 1.4.0` below.

```mermaid
flowchart TD
    K["K<br/>64 B, as in format 1.3.0"]
    nb["n<br/>1 B, in the header"]
    salt["salt<br/>32 B, in the header"]
    nonces["nonce A, nonce B, nonce C<br/>12 B each, in the header"]
    K --> tw["HMAC-SHA-512 under K of<br/>N tweak ‖ n ‖ salt ‖<br/>nonce A ‖ nonce B ‖ nonce C"]
    nb -.-> tw
    salt -.-> tw
    nonces -.-> tw
    tw -- "64 bytes" --> tk["K_tw<br/>tweak key"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class K,nb,salt,nonces src
    class tw,tk once
```
```mermaid
flowchart TD
    tk["K_tw<br/>tweak key"]
    nb["n<br/>1 B, in the header"]
    salt["salt<br/>32 B, in the header"]
    nonces["nonce A, nonce B, nonce C<br/>12 B each, in the header"]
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
    DAB --> mode["three ChaCha20 streams<br/>for the 2^n blocks of segment s:<br/>counter j, nonces A, B, C"]
    DC --> mode
    nonces --> mode

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class nb,salt,nonces,j src
    class tk once
    class sg,tab,tc,DAB,DC,mode per
```

Grey is what comes in, blue is done once per file, amber for every segment or pair of segments. The five kinds of HMAC message, byte for byte:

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

$n$ goes into the tweak key alone: the keys of every segment depend on it, the MAC key and the mask do not, and the tag covers it in the header. Two files of one key file with the same salt and the same three nonces at two levels have tweak keys of their own. Every message has at most 93 bytes and fits one block of SHA-512 with its padding, so every HMAC call is two compressions once the key pads are absorbed.


### The keys of a segment {#sec:vi-9-3}

Every segment has three keys of 32 bytes, one for each stream, made as the keys of a block are in @sec:vi-8-4 with the segment number $s$ in the place of the block number: the output for $s$ gives keys A and B of segment $s$, and $U_k$ gives key C to segments $2k$ and $2k+1$. They serve every block of the segment, each block at its own counter. At $n = 8$:

| Block $j$ | Segment $s$ | Last 8 bytes of the message for keys A and B | Pair $k$ | Key C | Counter, word 12 |
|---|---|---|---|---|---|
| 0 | 0 | `00 00 00 00 00 00 00 00` | 0 | the first half of $U_0$ | 0 |
| 255 | 0 | `00 00 00 00 00 00 00 00` | 0 | the first half of $U_0$ | 255 |
| 256 | 1 | `00 00 00 00 00 00 00 01` | 0 | the last half of $U_0$ | 256 |
| 66304 | 259 | `00 00 00 00 00 00 01 03` | 129 | the last half of $U_{129}$ | 66304 |
| $2^{32}-1$ | $2^{24}-1$ | `00 00 00 00 00 ff ff ff` | $2^{23}-1$ | the last half of $U_{2^{23}-1}$ | $2^{32}-1$ |
| $2^{32}$ | $2^{24}$ | `00 00 00 00 01 00 00 00` | $2^{23}$ | the first half of $U_{2^{23}}$ | 0 |

$2^n$ divides $2^{32}$, so the counter wraps where a segment ends, after 256 GiB: block $2^{32}-1$ is the last of its segment and block $2^{32}$, at counter 0 again, the first of the next, and no key meets one counter twice. One HMAC call for keys A and B serves the $2^n$ blocks of a segment, and one for key C the $2^{n+1}$ blocks of a pair of segments: three compressions for 256 blocks at `medium`, for 32 at `high`, and for one block at `max`, which is the count of format 1.3.0. The cipher takes the blocks in runs of up to eight, and makes keys A and B of a segment when its first block comes and the output for key C when the first block of a pair of segments comes (`crypt` in `src/groovychacha_cipher.cpp`).


### One segment through three streams {#sec:vi-9-4}

The state of every stream is that of @sec:vi-8-5, with the keys of the segment: words 4 to 11 are $T_s^A$, $T_s^B$ or $T_s^C$, word 12 is the counter $j \bmod 2^{32}$ of the block, and words 13 to 15 are nonce A, B or C. Within a segment each stream is ChaCha20 as it is normally used, one key and one nonce at counters that follow each other:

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

Encryption and decryption are the same operation:

```
encryption    c_j  =  m_j  ⊕  ChaCha20( T_s^A, j mod 2^32, nonce A )
                           ⊕  ChaCha20( T_s^B, j mod 2^32, nonce B )
                           ⊕  ChaCha20( T_s^C, j mod 2^32, nonce C ),     s = floor(j / 2^n)
decryption    m_j  =  c_j ⊕ the same three keystream blocks
```

Someone who knows the plaintext of a block sees the XOR of its three keystream blocks, as in @sec:vi-8-5. From $n = 1$ on, two known blocks of one segment show two such XORs under the same three keys, 1024 bits against 768 bits of key, and they fix the keys: a meet-in-the-middle finds them with about $2^{512}$ operations and memory for $2^{256}$ keystream blocks, the level of the search for $K$. The keys of a segment open that segment of that file and nothing else. A key makes $2^n$ keystream blocks at one nonce, 256 at `medium`, and none of them is seen alone. What this buys and costs is in [@sec:an-3-5; @sec:an-7-8].


### Work per block and per file {#sec:vi-9-5}

Counted from the code, for encryption and for decryption alike:

```
per 64-byte block at medium (n = 8)
  ChaCha20 block functions   ████████████    3      (one for each stream; 64 bytes out, all used)
  SHA-512 compressions       ██              0.51   (3 for the keys of a segment over its 256 blocks: 0.012;
                                                     0.5 for the tag: 64 of the 128 bytes of a block of SHA-512)
  64-byte XORs               ████████████    3      (the three keystream blocks onto the block)

per 64-byte block at high (n = 5)
  SHA-512 compressions       ██              0.59   (0.094 for the keys, 0.5 for the tag); the rest as at medium

per 64-byte block at max (n = 0)
  SHA-512 compressions       ██████████████  3.5    as in format 1.3.0; the rest as at medium

per file, before the first block and after the last
  as in format 1.3.0, with ⌈(94 + 64N)/128⌉ compressions for the header of 77 bytes and the ciphertext
```

One bar cell is a quarter of an operation. A file of $N$ blocks in $S = \lceil N/2^n \rceil$ segments takes $3N$ ChaCha20 block functions and

$$13 + 2S + 2\lceil S/2\rceil + \lceil (94 + 64N)/128\rceil$$

compressions of SHA-512:

| File | Blocks $N$ | ChaCha20 block functions | SHA-512 compressions at `medium`, `high`, `max` |
|---|---|---|---|
| the smallest, 205 bytes | 1 | 3 | 19, 19, 19 |
| `test/format-1.4.0/hello.bin`, 333 bytes | 3 | 9 | 20, 20, 26 |
| `test/format-1.4.0/segments.txt` sealed, 19341 bytes | 300 | 900 | 170, 194, 1064 |
| 1 MiB of message | 16385 | 49155 | 8403, 9747, 57363 |

The compressions per block tend to $0.5 + 3/2^n$: 0.51 at `medium`, 0.59 at `high` and 3.5 at `max`. A guess of $K$ against the smallest file takes 9 of the 19 compressions, as in format 1.3.0, and no ChaCha20 block function at all (@sec:an-5-7).

Measured with a key file on one core of an Intel Core Ultra 7 265 under Linux (`taskset`), the program that writes format 1.4.0, the build of the `ci` preset, best of three: 16 MiB take 0.079 s to encrypt and 0.069 s to decrypt at `medium`, about 212 MB/s, 0.086 s and 0.077 s at `high`, about 195 MB/s, and 0.346 s and 0.340 s at `max`, about 48 MB/s; with the portable ChaCha20 code 0.140 s and 0.132 s at `medium`, about 120 MB/s, 0.146 s and 0.139 s at `high`, and 0.408 s and 0.398 s at `max`. At `max` the compressions of SHA-512 set the speed, as in format 1.3.0. At `medium` and `high` the keys cost little, and the three block functions and the tag of every block set it, so there the vector code of ChaCha20 makes the program faster, about 1.8 times at `medium`. A phrase costs what it costs in @sec:vi-8-7.

For why the construction is built like this, read @part:security. For the functions behind each box, `derive_keys`, `derive_keys_130`, `derive_keys_140`, `tweak`, `keys_ab`, `keys_c`, `crypt`, `chacha20_blocks`, `pad32`, `unpad32`, `pad64`, `unpad64`, `seal`, `unseal` and the constructors of `GroovyChaChaCipher`, `GroovyChaChaCipher130` and `GroovyChaChaCipher140`, read @part:implementation, `src/keys.cpp`, `src/groovychacha_cipher.cpp`, `src/chacha20.cpp`, `src/sha512.cpp` and `src/container.cpp`.

