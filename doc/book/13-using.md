# Using GroovyChaCha {#ch:using}

## How to use GroovyChaCha with e-mail software {#sec:rd-5}

Encrypt whatever you like to transmit, using the `act=em` option. Copy the result into a message, and send the message. The recipient must export the message into a file, and decrypt that file using the `act=dm` option. GroovyChaCha can search for the code in the file, since the code is encapsulated by identification lines.

```sh
./groovychacha act=em in=letter.txt out=letter.gcha key=my.key
./groovychacha act=dm in=letter.gcha out=letter.txt key=my.key
./groovychacha act=em in=letter.txt out=letter.gcha key=my.key level=max   # every block with keys of its own
./groovychacha act=dm in=old.gcha out=old.txt key=four.key                 # a message of format 1.2.0 or 1.0.0
```

On Windows: `.\groovychacha.exe act=em in=letter.txt out=letter.gcha key=my.key` in PowerShell, and the same without `.\` in `cmd.exe` when the program is in a folder of the `PATH`.

`my.key` is a key file of eight keys and `four.key` one of four, which opens messages of formats 1.2.0 and 1.0.0 (@sec:rd-7). The identification lines name the format: `*BEGIN GroovyChaCha 1.4.0 message` and `*END GroovyChaCha 1.4.0 message`, or the same with `1.3.0`, `1.2.0` or `1.0.0`, and they must each start a line. Both lines name the same format, and the encrypted data between them is of that format. A message whose lines name no format is error 8 (the beginning) or error 11 (the end); an end line of another format is error 11, and data of another format between the lines is error 13. The CRC-32 on the last line catches damage in transmission (error 12); the HMAC tag is what authenticates the message. With `phrase` in the place of `key=`, the words `argon2i` and `argon2id` work as in normal style (@sec:rd-7).

GroovyChaCha always writes the message with LF line endings. It reads it back however a mail program or an editor saved it: with CR LF or CR line endings, with a byte order mark, as UTF-16 (with its byte order mark), with the damage that quoting in a reply does to it, and with other text before and after it.

## How to use GroovyChaCha normal style {#sec:rd-6}

Encrypt using the `act=e` option, and decrypt using the `act=d` option. `act=d` needs no word: the header of the file says which format it is, its level, and how its key is made.

```sh
./groovychacha act=e in=myfile out=myfile.gcha key=my.key              # a key file of eight keys: format 1.4.0, medium
./groovychacha act=e in=myfile out=myfile.gcha key=my.key level=high   # 32 blocks to a segment
./groovychacha act=e in=myfile out=myfile.gcha key=my.key level=max    # every block with keys of its own
./groovychacha act=e in=myfile out=myfile.gcha phrase                  # a phrase, through Argon2i
./groovychacha act=e in=myfile out=myfile.gcha phrase argon2id         # a phrase, through Argon2id
./groovychacha act=d in=myfile.gcha out=myfile.out key=my.key          # a key file that fits the format of the file
./groovychacha act=d in=myfile.gcha out=myfile.out phrase              # a phrase, either Argon2 variant, any format
```

The output file contains High-ASCII and should be treated as binary data. Your own data is never translated either: a text file with CR LF line endings decrypts to exactly that file. File names are given to the system as they are, never normalised; a name may hold any character the system allows. On Windows the program takes its arguments as Unicode from the system, so a file name in any script works in PowerShell and `cmd.exe` alike; a backslash or a forward slash both separate folders there.

## Error levels {#sec:rd-9}

The program ends with one of sixteen levels: 0 when all went well, and 1 to 15 for an error. You can use these in a shell script or in a parent program.

| Level | Meaning |
|------:|---------|
| 0 | Normal program termination. |
| 1 | Unable to read from a certain file. |
| 2 | Unable to write to a certain file; also a symbolic link as output (on Windows any link or junction), and a FIFO as output that belongs to another user (Linux, macOS). |
| 3 | Wrong number of parameters: fewer than four or more than seven; also when the program is run without arguments, after the help text. |
| 4 | Invalid option, also a word that the program does not know, `format=` among them, `level=` with a value that names no level, and `GROOVYCHACHA_LEVEL` with such a value when encrypting without the word; on Windows also an argument that is not valid Unicode (an unpaired surrogate). |
| 5 | Faulty key file; also a key file that does not fit the format: eight keys for formats 1.4.0 and 1.3.0, four for formats 1.2.0 and 1.0.0, so a key file of four keys when encrypting (@sec:rd-7). |
| 6 | Input file and output file must differ; so must the key file and the output file, also through a link. |
| 7 | Not enough memory; phrase mode needs 2 GiB free (see below). |
| 8 | Can't find beginning of code. |
| 9 | Duplicate argument on command line (also `level=` twice); also `argon2i` together with `argon2id`, and `phrase` together with `key=`. |
| 10 | Argument missing on command line (also `argon2i` or `argon2id` when encrypting with `key=`, where there is no phrase), or no usable phrase (too short, too long, not valid UTF-8, or with a control character, when it does not come from a terminal; also when the input ends before a phrase is typed, with Ctrl+D on Linux and macOS or Ctrl+Z and Enter in a Windows console, and when the echo of the terminal or console cannot be switched off). |
| 11 | Can't find end of code. |
| 12 | CRC error, e-mail style only. |
| 13 | Authentication failed: wrong key, or data damaged or altered, or not a file of format 1.4.0, 1.3.0, 1.2.0 or 1.0.0, or a file of format 1.4.0 with an n above 16, or an e-mail text whose lines name one format around data of another; also a file whose header asks for another phrase derivation than the two that encryption writes. |
| 14 | System random generator failed. |
| 15 | The 2 GiB table could not be locked in RAM, and `requirelock` or `GROOVYCHACHA_REQUIRE_LOCK=1` is given (@sec:rd-8). |

**Level 7** is decided before the memory is taken, from what is free and from the limits set on the process: on Linux the `MemAvailable` of the kernel, the cgroup limits and the `ulimit -v` and `-d` limits; on macOS the free, inactive and purgeable pages and the `ulimit -v` and `-d` limits, which is an estimate (a heavily loaded Mac may report too little although macOS would have swapped; then error 7 is a false alarm, and closing something helps); on Windows the free physical memory, the free commit limit and the memory limit of a job object the process runs in. The program never runs with less and never lets the system kill it for lack of memory.
