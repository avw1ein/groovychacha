# Keys {#sec:rd-7}

There are two sorts of keys: a key file with eight random keys, or a phrase from which the key is derived. A key file of four keys opens the files of formats 1.2.0 and 1.0.0 that were made with it. Everything that matters about choosing and handling them is in this section.

## Key file {#sec:rd-7-key-file}

```sh
key=sample512.key
```

Examine the file `sample512.key` to see how to construct a key file. It's an ASCII file with eight 64-bit keys in hexadecimal: eight lines of 16 hexadecimal digits, 64 bytes in all, which make the 512-bit key K of formats 1.4.0 and 1.3.0. Every bit counts. A key file for formats 1.2.0 and 1.0.0, such as `sample.key`, has four such lines, 32 bytes, which make a 256-bit key. A key is the first word of its line; what follows it on the line is a comment. Empty lines and lines that start with `;` are skipped, and spaces and tabs before a key are allowed. After the fourth key, the next line that is neither empty nor a comment decides: when it starts with a key, the file has eight keys, and the next three such lines must start with keys as well; when it starts with anything else, the file has four keys, and that line and the rest are not read, as the text after the keys of `sample.key` is not. What follows the eighth key is not read. So a fifth key with a typing error that makes it no key, a missing digit for example, makes a file of eight keys one of four, which formats 1.4.0 and 1.3.0 refuse. The lines may end in LF, CR LF or CR, and the file may start with a byte order mark or be UTF-16 with one, as some editors write it. A key file written by Windows PowerShell 5.1 with `>` is UTF-16 with a byte order mark, which the program reads; so is one from PowerShell 7 (UTF-8) or a Windows editor. Anything else is error 5, and the message names the file, never its contents. The program reads the key file into memory that is locked in RAM where the system allows it and wiped after use (@sec:rd-8).

The key file must fit the format: formats 1.4.0 and 1.3.0 take a key file of eight keys, formats 1.2.0 and 1.0.0 one of four. One that does not fit is error 5, when encrypting and when decrypting, before any key is used, and the message names the file and the number of keys the format needs, for example `ERROR#5: Faulty keyfile: four.key (format 1.4.0 needs eight keys)`, which is what encrypting with a key file of four keys gives. The program never takes half of a key file of eight keys as a key of 256 bits, and never makes a key of 512 bits from four keys.

Fill it with random values; eight random keys give formats 1.4.0 and 1.3.0 their full 512 bits, and keys typed by hand have far fewer. On Linux and macOS this command makes a key file of eight keys from `/dev/urandom`:

```sh
(umask 077; od -An -v -tx1 -N64 /dev/urandom | tr -d ' \n' | fold -w16 | tr a-f A-F > my.key)
```

`od` reads 64 random bytes and prints them as 128 hexadecimal digits, `tr -d` takes the spaces and line ends out, `fold` cuts the digits into eight lines of 16, and the last `tr` makes the letters capitals (the program takes both). `umask 077` gives the new file mode 0600, so that only you can read it, and the parentheses keep the mask of your shell as it is. The file has this form (an example of the form, not a key to use):

```text
EEEF123E1E098D0E
0D70EF4FED52530A
2231B11A32354D37
7DBAA4EBEBA8CD6B
C85C5FEDAD42D76C
AEE3347B7782D3DC
D03E19D97D5A9C54
FCD6DF7AF0CEC049
```

Give every key file a name of its own: the command replaces a file `my.key` that is already there, and the files encrypted with the old keys cannot be opened after that; a file that is replaced also keeps its old mode. On Windows, take 128 random hexadecimal digits from a password manager and write them as eight lines of 16.

A key file of four keys, such as `sample.key`, holds the 256-bit key of formats 1.2.0 and 1.0.0. It opens the files of those formats that were made with it, and the program encrypts nothing with it: keep it for as long as you keep those files.

**Never give a key file of eight keys to a release before 1.3.0.** Releases 1.0.0 to 1.2.3 read the first four keys of such a file, ignore the rest, and encrypt with those four as a key of 256 bits. A file made that way is protected by the first half of your key alone: about 2^256 guesses instead of 2^512, about 2^128 on a quantum computer. Whoever finds that half needs a search of only 2^256 more for the other half, and then opens your files of formats 1.4.0 and 1.3.0 as well. For the same reason, never make a key file of eight keys by adding four keys to a key file of four that has been used: make a new one with the command above. From release 1.3.0 on, the program refuses a key file of eight keys for formats 1.2.0 and 1.0.0 (error 5).

Keep the key file where only you can read it, and keep a copy in a safe place: without it the files cannot be opened.

On Linux and macOS the program warns when the mode of the key file lets other users read it (the read bit of the group or of all others):

```text
WARNING: other users can read the key file: my.key
```

It is a warning on the error stream, not an error: the run goes on and the level at its end is the same. `chmod 600 my.key` makes the file yours alone; if others may have read it, make a new key file and encrypt with that. The warning follows the mode that the system reports for the file, not that of its folder, and a file system without such modes (FAT, some network mounts) can report a file as readable by all whatever you do. On Windows, who may read a file is in its access list, which the program does not examine, so there is no warning.

**NEVER use `sample512.key` or `sample.key` for real data.** They are published together with this program, so anyone can decrypt what you encrypt with them. They are meant for the demonstration in @sec:rd-1 only.

## Phrase {#sec:rd-7-phrase}

Put `phrase` on the command line instead of `key=` (and, if you want the program to refuse to run when the 2 GiB table could be swapped out, `requirelock` after it; @sec:rd-8). The program prompts for a phrase of 20 to 1000 characters. The key is derived with Argon2 (RFC 9106), a slow function that needs 2 GiB of memory, and a random salt, so the same phrase gives different keys for every file and every guess costs an attacker that memory as well. Argon2 gives the key K of the file: 64 bytes in formats 1.4.0 and 1.3.0, 32 bytes in formats 1.2.0 and 1.0.0. If the machine cannot provide 2 GiB, the program stops with error 7 rather than running with less (@sec:rd-9 says how that is decided). The time that the derivation takes passes again when a file is opened.

**Argon2i and Argon2id.** The program has two variants of Argon2, and a file says in its header which one made its key:

- **Argon2i** with 2 GiB of memory, 6 passes and 4 lanes. It is the default. The word `argon2i` on the command line when you encrypt, or `GROOVYCHACHA_ARGON2I=1` in the environment, asks for it by name.
- **Argon2id** with 2 GiB of memory, 1 pass and 4 lanes, the first recommendation of RFC 9106. It is about four times faster. To use it, put the word `argon2id` on the command line when you encrypt, or set `GROOVYCHACHA_ARGON2ID=1` in the environment (exactly `1`).

A word goes before a variable, and when both variables are set and no word is given, Argon2i is used. `argon2i` together with `argon2id` is error 9.

Deriving the key takes about 7.7 seconds with Argon2i and about 1.8 seconds with Argon2id on Linux x86-64 (@sec:rd-2-5).

Argon2id reads memory at places that depend on the phrase during most of its run, and on a machine where other, untrusted code runs at the same time on the same processor (a shared server, a virtual machine on shared hardware, a workstation with other users) such a program can watch the processor cache and use what it sees to test guesses of the phrase. Argon2i addresses memory independently of the phrase from beginning to end, so there is nothing to watch; the price is the longer run, and less resistance to attacks that trade time for memory, which the extra passes make up for (RFC 9106 section 7). Argon2id is what RFC 9106 recommends, and on a machine that only you use, where no such program runs, `argon2id` saves the time. Argon2i does not help against whoever controls the machine itself (the administrator, the hypervisor), who can read the phrase and the table from memory. Before Argon2 the phrase is brought into its canonical form (below), and that is done in the same steps and with the same memory accesses for every phrase of one length, whatever its characters: such a program can learn how long the phrase is and nothing else about it (@part:security).

Which variant a file uses is written in its header and is checked with the rest of it, so opening a file takes no word and no variable (a word or a variable given when decrypting is ignored). The header is read before the file can be checked, so the program runs a phrase only through the two derivations above, the ones that encryption writes: a file whose header asks for anything else (less memory, other passes or lanes) is error 13, and the phrase is not used for it. A file cannot choose a cheap derivation for whoever opens it. It can name either of the two, and a file made with `argon2id` is opened with Argon2id. With `key=` there is no phrase to derive a key from: `argon2i` and `argon2id` are error 10 when encrypting, the variables are ignored.

On a terminal the phrase is read with the echo off and, when encrypting, asked twice; from a pipe or a file it is read as it comes. If the echo of the terminal cannot be switched off, the program reads nothing and stops with error 10. The program also stops with error 10 when the input ends before a phrase is typed.

Before the key is derived, the phrase is brought into one canonical form, so that the same phrase gives the same key whatever system, keyboard, terminal or pipe it comes from:

- The line ending (LF or CR LF) and trailing spaces are not part of the phrase. Leading spaces are.
- The phrase must be valid UTF-8 and must not hold a control character, such as a tab or what an arrow key sends. Otherwise it is refused, for encryption and for decryption alike, before anything is derived: on a terminal the program asks again, otherwise it stops with error 10.
- Characters that can be entered in more than one way become one (Unicode normalisation form NFKC, Unicode 18.0.0): an accented letter typed as one character or as a letter followed by its accent, full-width and half-width forms, no-break and other spaces, ligatures.
- Invisible characters are removed: zero width spaces and joiners, soft hyphens, direction marks, variation selectors, a byte order mark.
- The phrase must hold at least 20 and at most 1000 characters, counted after all this, as characters and not as bytes. A phrase with fewer or with more is refused in the same way as one that is not valid UTF-8. So is a line of more than 16000 bytes, whatever it holds: that is 16 bytes for every character a phrase may have.

What stays different: upper and lower case, and characters that only look alike, such as straight and curly quotes, a hyphen and a dash, or a Latin and a Cyrillic letter. When a phrase is piped in, the pipe must carry UTF-8. A shell that converts the phrase to another character set before GroovyChaCha sees it gives another phrase, and GroovyChaCha cannot tell. A phrase of random printable ASCII characters avoids all of this. Per system:

- **Linux and macOS:** a UTF-8 terminal and shell pipe UTF-8, which is what the program wants.
- **Windows PowerShell 5.1** (`powershell.exe`) pipes ASCII to a program by default, so every other character becomes a `?` and the program derives the key of another phrase, with no error. Such a file does not open with the real phrase. Set `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` first, or use PowerShell 7 (`pwsh`), which pipes UTF-8. Typing the phrase at the prompt avoids the problem, and so does a phrase of ASCII only.
- **Windows `cmd.exe`** pipes in the code page of the console: run `chcp 65001` first. Under another code page the bytes are not valid UTF-8 and the program refuses the phrase with error 10, so there is no wrong key, only an error.
- **Windows terminals:** the console is supported (the tests type through a pseudo-console, which Windows Terminal uses as well); the program reads the phrase from the console as UTF-16 and turns it into UTF-8. A terminal that presents standard input as a plain pipe (for example mintty without a pseudo-console) shows the phrase as it is typed and does not ask twice; the key is still right.
- In a Windows console, Ctrl+Z at the start of a line ends the input, as Ctrl+D does in a Linux or macOS terminal; either gives error 10 when no phrase was typed.

Characters assigned in Unicode after version 18.0.0 are not folded, and the folding stays as it is for every format.

**The phrase is the guessable part of the system, because a person chooses it.** A phrase a person can remember follows the patterns of a language, which is exactly what a guessing program tries first. The cipher cannot be stronger than the phrase: ordinary text carries only 1 to 1.5 bits per character, so a 20-character sentence is worth 20 to 30 bits and even a long one stays far below the 512 bits of the key of formats 1.4.0 and 1.3.0, or the 256 bits of the others. Every guess costs the attacker one Argon2 run with 2 GiB of memory, on one file. Typing errors, reuse of a phrase from elsewhere, and writing it down where it can be found are the other usual ways a phrase fails, and no cipher fixes them.

**So: let a password manager generate a random string, store it there, and use that as the phrase.** How long the string must be depends on the characters it draws from:

| Target | Printable ASCII (95 characters) | Letters and digits (62) | Hexadecimal (16) | Diceware words (7776) |
|---|---|---|---|---|
| 128 bits | 20 | 22 | 32 | 10 |
| 256 bits (the key of formats 1.2.0 and 1.0.0) | 39 | 43 | 64 | 20 |
| 512 bits (the key of formats 1.4.0 and 1.3.0) | 78 | 86 | 128 | 40 |

The 20-character minimum is sized for such random input: 20 random printable ASCII characters carry about 131 bits. The 1000 characters that a phrase may hold are many times what any row of this table asks for.

Against a quantum computer the effective strength of a phrase halves (Grover's algorithm): for 128 bits of post-quantum security, the level of a 256-bit key, take the 256-bit row, and for 256 bits, the level of the 512-bit key of formats 1.4.0 and 1.3.0, the 512-bit row.

Details are in @part:security. If you must rely on memory alone, use a long sentence that exists nowhere else, and treat it as the lesser option it is.

## Handling {#sec:rd-7-handling}

- Don't send keys or phrases through insecure channels.
- Don't use the same key or phrase for everything.
- Don't write your keys on your keyboard, and don't pipe a phrase in from a shell command line that ends up in your history.
- Don't share your keys with others, unless they need them.

## Intramural security {#sec:rd-8}

This kind of security is not trivial because, for example, original files won't be destroyed. If you work on a computer connected to a LAN or WAN, it's also possible for someone else to peek at your computer. GroovyChaCha keeps your data in a single buffer that is encrypted or decrypted in place and wiped after writing, and erases keys and the phrase from memory when it is done with them, also when it stops with an error. It reads the phrase and the key file without stdio, so no library buffer keeps a copy. It asks the system to keep the keys, the text of the key file, the phrase and the working variables of the cipher in RAM, and the 2 GiB of the phrase derivation as well when the system allows it. Your data is not locked, because it can be as large as the file, and without enough locked memory the system can still swap any of this to disk; encrypted swap is the remedy, and hibernation (suspend to disk) writes all of RAM to disk whatever a program locked, so do not hibernate while you work with secrets, or encrypt the disk. ChaCha20 runs as portable code or as vector code (AVX2, NEON), both with only additions, XORs and fixed rotations, so its running time and memory access pattern do not depend on the key or the data; the Argon2id phrase derivation reads memory at data-dependent addresses after its first half pass, which Argon2i, the default, does not; see @part:security.

All of the following is best effort: a failing call is ignored and the program carries on, and none of it is a boundary against root or an administrator, who can read any process.

| | Linux | macOS | Windows |
|---|---|---|---|
| Core and crash dumps | `RLIMIT_CORE` is 0; the process is marked non-dumpable; blocks of 64 KiB and more are excluded from dumps | `RLIMIT_CORE` is 0 | the error dialog of a crash is switched off; the 2 GiB table, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps (not verified: no call reads that back) |
| A debugger of the same user | refused (non-dumpable) | refused (`PT_DENY_ATTACH`; not verified, see below), and the program is signed with the hardened runtime and without `get-task-allow` | refused: the access list of the process gives its owner only the right to query, wait for and end it, none to read or write its memory; an administrator, and any process that has the debug privilege enabled, still gets in |
| Code from outside | - | the hardened runtime refuses injected libraries and code that is not signed | the process allows no code generated at run time, no extension points (hooks, AppInit DLLs), no images from network shares and no child process |
| The CPU | on arm64 the data-independent timing mode (DIT) is switched on where the CPU has it | the same, on Apple silicon | the same, on arm64 |
| The 2 GiB table (phrase mode) | a `memfd_secret` mapping (Linux 5.14 and later) when `RLIMIT_MEMLOCK` is at least 2 GiB or the process has `CAP_IPC_LOCK`: never swapped, no hibernation while it exists, and out of the kernel's own view of memory, so that not even root can read it through `/proc/<pid>/mem` or `ptrace`; otherwise `mlock`, as far as the limit allows, and swappable when it does not | `mlock`, as far as the system allows; swappable when it does not | `VirtualLock`, after raising the working set when needed; pageable when that fails |
| Keys and phrase kept in RAM | `mlock`, as far as `RLIMIT_MEMLOCK` (`ulimit -l`) allows | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Key file that others can read | a warning when the mode of the file lets the group or all others read it; the run goes on | as on Linux | no warning: the access list of the file is not examined |
| Files written | written to a file in the directory of the output that has no name while it is written (mode 0600), gets the name `.groovychacha.tmp.XXXXXX` when it is complete and its data is flushed to the disk, and replaces the output right after: a failed write leaves an existing output unchanged, and an existing file's mode, owner and hard links are not kept; a run that ends while it writes, whatever ends it (Ctrl+C, a closed terminal, `kill -9`), leaves no file behind; on a file system that has no files without a name, or without `/proc`, the temporary file carries its name from the start: a run that a signal ends while it writes (Ctrl+C, a closed terminal, a limit on the size of a file or on CPU time) takes it with it, and `kill -9` leaves it; a symbolic link as output is refused (error 2); a device such as `/dev/null` or a FIFO as output is written to directly, and the FIFO must be yours or root's (error 2 otherwise); the input file or the key file as output, also through a link, is error 6 | there are no files without a name: the temporary file carries its name `.groovychacha.tmp.XXXXXX` (mode 0600) from the start, a run that a signal ends while it writes takes it with it and `kill -9` leaves it; its data is flushed through the cache of the drive as well (`F_FULLFSYNC`), where the file system has that, before it replaces the output; the rest as on Linux | written to a temporary file next to the output and moved over it when it is complete and its data is flushed to the disk; until then the temporary file is marked to be deleted with its last handle, so that a run that is ended while it writes (Ctrl+C, a closed console) leaves none (not verified: no test ends the program at that moment); a new file, a decrypted one as well, inherits the access list of its folder (deliberately: an encrypted file is made to be shared, and a list of the owner alone would also keep out the backup and virus scanners that run as the system), so whoever may read the folder may read what is decrypted into it; for files that only you may read, restrict the output folder once, for example `icacls <folder> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`, and every new file in it inherits that; a link as output is refused; the input file or the key file as output is error 6 |

The word `requirelock` on the command line (in any position, at most once), or `GROOVYCHACHA_REQUIRE_LOCK=1` in the environment, turns a table that could not be locked in RAM into an error; it concerns phrase mode only, which is where the 2 GiB table is, and either one is enough: the program stops with level 15 before it writes anything. Without it a table that cannot be locked is used anyway, and encrypted swap is the remedy. On Linux an ordinary user has an `ulimit -l` far below 2 GiB, so the setting is mostly for machines where the limit is raised on purpose (`ulimit -l unlimited` as root, `LimitMEMLOCK=infinity` in a service, `setcap cap_ipc_lock+ep` on the program). On macOS it asks for `mlock` to succeed. On Windows there is no such limit to raise: the program asks the system for a working set large enough to lock the table (`SetProcessWorkingSetSize`), and the system grants it or not depending on the memory that is free, so `requirelock` decides there from run to run.

The program itself is built with the hardening of the compiler and the linker. On Linux: stack protection, `_FORTIFY_SOURCE=3`, a position-independent executable with read-only relocations and a stack that cannot be executed, and control-flow protection (IBT and shadow stack on x86-64, PAC on arm64, and BTI where every part of the program has it, which the static release binary does not, since its C library has no BTI). On macOS: stack protection, `_FORTIFY_SOURCE=2`, a position-independent executable, and a signature with the hardened runtime and no entitlements (ad hoc; the release binary is not notarized). On Windows: stack protection (`/GS`, `/sdl`), the Spectre mitigation of the compiler, control flow guard, ASLR with high entropy, DEP, and CET shadow stack compatibility on x86-64. The build checks the result. The tests read the access list and the mitigation policies back from the running Windows process, the limits on Linux and macOS, and the signature with the hardened runtime on macOS. That a debugger cannot attach on macOS is not verified: the test machines refuse every debugger, so there is nothing to compare with. Security software may slow the 2 GiB derivation on Windows. Nothing here protects against malware that runs as you.
