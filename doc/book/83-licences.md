# Licences and disclaimer {#ch:licences}

GroovyChaCha and this book are released under the MIT License. The tables that the program uses to bring a phrase into its canonical form are derived from the Unicode Character Database and come under the Unicode License. Both texts follow, and after them the disclaimer.

## The MIT License {#sec:licence-mit}

MIT License

Copyright (c) 2026 Andy van Wezel

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

## The Unicode License {#sec:licence-unicode}

UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2026 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a copy of data files and any associated documentation (the "Data Files") or software and any associated documentation (the "Software") to deal in the Data Files or Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, and/or sell copies of the Data Files or Software, and to permit persons to whom the Data Files or Software are furnished to do so, provided that either (a) this copyright and permission notice appear with all copies of the Data Files or Software, or (b) this copyright and permission notice appear in associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES, OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall not be used in advertising or otherwise to promote the sale, use or other dealings in these Data Files or Software without prior written authorization of the copyright holder.

## Disclaimer {#sec:rd-10}

GroovyChaCha encrypts text files or executables in format 1.4.0, and decrypts formats 1.4.0, 1.3.0, 1.2.0 and 1.0.0. Formats 1.4.0 and 1.3.0: three ChaCha20 streams on 512-bit blocks under a 512-bit key, authenticated with HMAC-SHA-512; three 256-bit keys of their own serve every segment of 2^n blocks in format 1.4.0, with n from the level, and every block in format 1.3.0. Formats 1.2.0 and 1.0.0: ChaCha20 on 256-bit blocks, every block with its own 256-bit tweak as its ChaCha20 key, under a 256-bit key, authenticated with HMAC-SHA-256. Intramural security is not trivial.

ChaCha20 is a stream cipher by Daniel J. Bernstein; the form that GroovyChaCha uses, with a 96-bit nonce and a 32-bit block counter, is specified in RFC 8439 of the Internet Research Task Force.

GroovyChaCha is free of charge, and provided as is. Andy van Wezel makes no claims and offers no warranties of any sort with GroovyChaCha. Andy van Wezel also assumes no responsibility for any sort of damage resulting from apparent or actual use of GroovyChaCha. The user accepts all responsibility for the use and distribution of the program. In some countries there are laws concerning encryption.

GroovyChaCha is released under the MIT License; @sec:licence-mit has the full terms. You may use, copy, modify, merge, publish, distribute, sublicense and sell copies of it, provided the copyright and permission notice are kept in all copies or substantial portions of the software.

The tables in `src/unicode_tables.h`, which the program uses to bring a phrase into its canonical form, are derived from the Unicode Character Database and come under the Unicode License v3; its text is in @sec:licence-unicode.
