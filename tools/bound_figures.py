#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The figures of the bounds (ANALYSIS.md, sections 2.1, 3.1, 3.2 and 11.1, and the sections that quote them).
# This script recomputes with exact arithmetic every number that the text gives for the bounds, and checks
# the counts that section 3.2 takes from a union bound against their exact distribution:
#
#   1. sections 2.1 and 13: the seconds of a year, the blocks of a year at the three levels from the measured
#      speeds, the years and bytes of 2^128 blocks at max, the speeds with the portable ChaCha20 code, and the
#      SHA-512 compressions of a file;
#   2. section 3.1: the term of the salts for 2^32 files and its even chance, the work at which the terms of
#      the bound reach 1 for the blocks of a year at each level, and the count of section 7.7 for the blocks
#      of a year at max;
#   3. section 3.2: the factors eta, eta' and delta_3 and the level (2^772/delta_3)^(1/3) for 2^32 to 2^80
#      files made in all, eta' for 2^128 files, the multicollision bound with 138! and with three
#      evaluations, the constants of a foreign file, the term of the key files, the share of a pair of files
#      with one salt and the term of a salt and three nonces drawn twice, and the count of the blocks whose
#      three states the calls of pi and its inverse reach, checked on random cases against D p^3/16;
#   4. the two counts: the expected largest number of key files that make a file with one salt, of files with
#      one salt or of nonces with one value, is at most the sum of which eta, eta' and delta_3 are made, and t
#      of q uniform draws among N values are equal with probability at most binom(q, t) N^-(t-1). Both are
#      checked against the exact distribution of the largest number of equal draws, for N from 3 to 1023
#      values and up to 128 draws, so for any way in which the files are shared among the key files;
#   5. sections 4 to 9: the count of section 7.7, the calls, look-ups and memory of the meet-in-the-middle of
#      section 7.8, the blocks of a key beside the 2^27 of the fewest of the published attacks, the sizes of
#      the messages and the header, the figures of the generic attacks on HMAC-SHA-512 and the length of a
#      phrase of 512 bits;
#   6. ChaCha20-Poly1305 beside the format (section 11.1): random nonces of 96 bits, and of 128 and 192 bits
#      for XChaCha20-Poly1305, drawn twice among 2^32 files, the even chance of a nonce of 96 bits drawn twice,
#      the limits P_MAX and C_MAX of RFC 8439, the probability n/2^102 of a forged file for the longest file
#      and for 1 MiB, and the levels at which the term p (d + 512)/2^256 and the term of the blocks of the
#      bound for many users of Degabriele et al. reach 1.
#
# It needs Python 3 and nothing else, takes no argument and a few seconds, and exits with 1 if a figure
# is not what the analysis says.
#
#   tools/bound_figures.py

import math
import random
import sys
from fractions import Fraction
from math import comb, factorial

failed = False
NS = 2**256 - 1  # the salts: the 256-bit values that are not all zero
NV = 2**96 - 1  # the nonces: the 96-bit values that are not all zero
N3 = (2**96 - 1) * (2**96 - 2) * (2**96 - 3)  # the three nonces of a file: not zero, all different
NN3 = (2**96 - 3) ** 3  # below N3: the last term of the bound of section 3.2


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def lg(x):
    """log2 of a positive integer or fraction, also far beyond the range of a float."""
    x = Fraction(x)
    return math.log2(x.numerator) - math.log2(x.denominator)


def eta(q, u=None, n=NS):
    """The sum of section 3.2, over t = 1 .. u of min(1, q^t / (t! n^(t-1))), and an upper bound of what is
    left of it when u is unbounded: (value, bound of the rest). With n = 2^256 - 1 it is eta for u key files,
    and eta' for u = q; with 3q draws, n = 2^96 - 1 and u = 3q it is delta_3 for files of up to 2^32 blocks."""
    total, t = Fraction(0), 1
    while u is None or t <= u:
        term = Fraction(q**t, factorial(t) * n ** (t - 1))
        if term >= 1:
            total += 1
        else:
            total += term
            if u is None and term < Fraction(1, 2**200):
                # each further term is at most q/(n (t+1)) < 1/2 times the one before it
                return total, 2 * term
        t += 1
    return total, Fraction(0)


def delta3(q, n_blocks=1):
    """delta_3 of section 3.2 for q files made in all, with at most n_blocks blocks in one file."""
    v, rest = eta(3 * q, None, NV)
    return (v + rest) * -(-n_blocks // 2**32)


def at_most(q, n, t):
    """The number of the sequences of q draws among n values in which no value comes more than t times."""
    ways = [1] + [0] * q  # ways[c]: c draws put on the values so far
    for _ in range(n):
        new = [0] * (q + 1)
        for c, w in enumerate(ways):
            if w:
                for i in range(min(t, q - c) + 1):
                    new[c + i] += comb(c + i, i) * w
        ways = new
    return ways[q]


def shown(x, text):
    """x as a table shows it: 1 + 2^-e, or a decimal with as many places as text has."""
    if text.startswith("1 + 2^"):
        return f"1 + 2^{round(lg(x - 1))}"
    places = len(text.split(".")[1]) if "." in text else 0
    return f"{float(x):.{places}f}"


def compressions(blocks, n):
    """SHA-512 compressions of a file of blocks blocks at n (section 13)."""
    segments = -(-blocks // 2**n)
    return 13 + 2 * segments + 2 * -(-segments // 2) + -(-(94 + 64 * blocks) // 128)


print("1. Sections 2.1 and 13")
year = Fraction(36525 * 86400, 100)
check(round(lg(year), 1) == 24.9, f"a year has {int(year)} seconds, 2^{lg(year):.3f}")
speeds = (("max", 0, 126, "133", 2100000, 45.9), ("high", 2, 70, "240", 3700000, 46.7), ("medium", 8, 53, "317", 4900000, 47.1))
blocks = {}
for name, n, ms, mbs, per_second, per_year in speeds:
    r = Fraction(16 * 2**20 * 1000, ms)  # 16 MiB in ms milliseconds (section 13)
    blocks[name] = r / 64 * year
    check(f"{float(r) / 1e6:.0f}" == mbs and abs(float(r / 64) - per_second) < 0.02 * per_second
          and round(lg(blocks[name]), 1) == per_year,
          f"{name}: 16 MiB in 0.{ms:03d} s, {float(r) / 1e6:.2f} MB/s, {float(r / 64):.0f} blocks of 64 bytes a second, "
          f"2^{lg(blocks[name]):.3f} in a year")
check(round(lg(Fraction(2**128) / blocks["max"]), 1) == 82.1 and 2**128 * 64 == 2**134,
      f"2^128 blocks, 2^134 bytes, take 2^{lg(Fraction(2**128) / blocks['max']):.3f} years of one core at max")
full = {"medium": 53, "high": 70, "max": 126}
builds = (("the portable SHA-512", (79, 127, 268), ["212", "132", "63"], [1.5, 1.8, 2.1]),
          ("the portable ChaCha20", (112, 131, 185), ["150", "128", "91"], [2.1, 1.9, 1.5]),
          ("the portable code of both", (137, 185, 326), ["122", "91", "51"], [2.6, 2.6, 2.6]))
for what, times, mbs, faster in builds:
    rates = [f"{16 * 2**20 / ms / 1000:.0f}" for ms in times]
    ratio = [round(ms / full[x], 1) for ms, x in zip(times, ("medium", "high", "max"))]
    check(rates == mbs and ratio == faster,
          f"with {what}, 16 MiB in {times[0]}, {times[1]} and {times[2]} ms at medium, high and max: {', '.join(rates)} MB/s; "
          f"the full program {', '.join(map(str, ratio))} times as fast")
check(round(70 / 53, 1) == 1.3 and round(70 / 126, 2) == 0.56 and round(126 / 53, 1) == 2.4 and (126 - 53) / 126 > 0.5,
      f"medium {126 / 53:.2f} times as fast as max; high takes {70 / 53:.2f} times the time of medium and {70 / 126:.2f} times "
      f"that of max; the keys take {(126 - 53) / 126:.2f} of the time at max")
counts = [compressions(1, 8), compressions(3, 8), compressions(300, 8), compressions(300, 5), compressions(300, 0)]
check(counts == [19, 20, 170, 194, 1064] and 19150 // 64 + 1 == 300 and 77 + 64 * 300 + 64 == 19341
      and all(compressions(b, 0) == 13 + 2 * b + 2 * -(-b // 2) + -(-(94 + 64 * b) // 128) for b in range(1, 50)),
      "SHA-512 compressions of a file: 19 for one block, 20 for three blocks at n = 8, and for the 300 blocks of "
      "segments.txt (19150 bytes, files of 19341) 170 at n = 8, 194 at n = 5 and 1064 at n = 0")
mib = 2**20 // 64 + 1
big = [compressions(mib, n) for n in (8, 2, 0)]
check(mib == 16385 and big == [8403, 20499, 57363] and [-(-mib // 2**n) for n in (8, 2, 0)] == [65, 4097, 16385]
      and 77 + 64 * mib + 64 == 1048781 and [round(0.5 + 3 / 2**n, 2) for n in (8, 2, 0)] == [0.51, 1.25, 3.5]
      and round(3 / 2**2, 3) == 0.75 and round(3 / 2**8, 3) == 0.012
      and compressions(300, 2) == 390 and -(-300 // 2**2) == 75,
      "1 MiB of message: 16385 blocks in 65, 4097 and 16385 segments, a file of 1048781 bytes, and "
      f"{big[0]}, {big[1]} and {big[2]} compressions at n = 8, 2 and 0; per block 0.5 + 3/2^n: 0.51, 1.25, 3.5; "
      "segments.txt at n = 2: 75 segments, 390 compressions")

print("2. Section 3.1")
for e, expected in ((32, -193), (64, -129)):
    q = 2**e
    term = Fraction(q * (q - 1), 2 * NS)
    check(round(lg(term)) == expected, f"2^{e} files: a salt drawn twice, q(q-1)/(2(2^256-1)) = 2^{lg(term):.2f}")
half = math.sqrt(2 * math.log(2) * NS)
check(round(math.log2(half), 1) == 128.2, f"a salt of 256 bits drawn twice is an even chance near 2^{math.log2(half):.2f} files")
q = 2**128
check(round(lg(Fraction(q * (q - 1), 2**513))) == -257, "2^128 files: two equal tags of 512 bits, q(q-1)/2^513 = 2^-257")
# the levels table: the term of the streams sigma_s t/2^256 in files of whole segments and in files of one block,
# and the terms of HMAC-SHA-512, (2q + q_d) t/2^512 with q the blocks of a year in files of one block
table = (("medium", 8, "216.9", "208.9", "463.9"), ("high", 2, "211.3", "209.3", "464.3"), ("max", 0, "210.1", "210.1", "465.1"))
for name, n, whole, one, hmac in table:
    b = blocks[name]
    got = (f"{256 - lg(b / 2**n):.1f}", f"{256 - lg(b):.1f}", f"{512 - lg(2 * b):.1f}")
    check(got == (whole, one, hmac),
          f"{name}, the blocks of a year: the term of the streams reaches 1 at t = 2^{got[0]} in files of whole segments "
          f"and at 2^{got[1]} in files of one block; the terms of HMAC-SHA-512 at 2^{got[2]}")
sd = math.sqrt(2 / math.pi) / 2 * 2**-128
check(round(math.log2(sd), 1) == -129.3 and round(lg(blocks["max"]) + math.log2(sd), 1) == -83.4,
      f"section 7.7: sqrt(2/pi)/2 2^-128 = 2^{math.log2(sd):.3f} per block, "
      f"2^{lg(blocks['max']) + math.log2(sd):.2f} for the blocks of a year at max")

print("3. Section 3.2")
table3 = ((32, "1 + 2^-193", "1 + 2^-30", "257.3"), (44, "1 + 2^-169", "1.02", "257.3"), (48, "1 + 2^-161", "2.0", "257.0"),
          (64, "1 + 2^-129", "3.0", "256.8"), (80, "1 + 2^-97", "6.0", "256.5"))
for e, eta_text, delta_text, level_text in table3:
    v = sum(eta(2**e, None, NS))
    d3 = delta3(2**e)
    level = (772 - lg(d3)) / 3
    ok = shown(v, eta_text) == eta_text and shown(d3, delta_text) == delta_text and f"{level:.1f}" == level_text
    check(ok, f"2^{e} files in all: eta' = {shown(v, eta_text)}, delta_3 = {shown(d3, delta_text)} ({float(d3):.6f}), "
              f"(2^772/delta_3)^(1/3) = 2^{level:.3f}")
d64 = delta3(2**64)
check(delta3(2**64, 2**33) == 2 * d64, "files of 2^33 blocks, 512 GiB: delta_3 doubles")
v = sum(eta(2**128, None, NS))
check(f"{float(v):.2f}" == "1.50" and round(512 - lg(v), 1) == 511.4, f"2^128 files: eta' = {float(v):.4f}, 2^512/eta' = 2^{512 - lg(v):.2f}")
check(all(eta(q2, u)[0] <= sum(eta(q2)) for q2 in (2**64, 2**128) for u in (1, 2, 5, 40)) and eta(2**64, 1)[0] == 1,
      "eta for u key files is at most eta' for as many files, and 1 for one key file")
check(16 * 2**768 == 2**772 and round(772 / 3, 2) == 257.33,
      f"p^3/(16 2^768) = p^3/2^772 reaches 1 at p = 2^{772 / 3:.3f}")
v, rest = eta(NS, None, NS)
check(factorial(57) < NS < factorial(58) and v + rest < Fraction(5706, 100),
      f"below 2^256 files: eta and eta' at most {float(v + rest):.4f}, below 57.06; 57! = 2^{lg(factorial(57)):.2f}, "
      f"58! = 2^{lg(factorial(58)):.2f}")
m = 138
union = Fraction(comb(2**512, m), 2 ** (512 * (m - 1)))
check(union <= Fraction(2**512, factorial(m)) and round(lg(Fraction(2**512, factorial(m))), 2) == -274.77
      and lg(Fraction(2**512, factorial(m - 1))) > -268,
      f"binom(2^512, 138) 2^(-512*137) <= 2^512/138! = 2^{lg(Fraction(2**512, factorial(m))):.2f}, below 2^-274 "
      f"(137! gives 2^{lg(Fraction(2**512, factorial(m - 1))):.2f})")
const = 137 * 137 + 137 + 2 + 2 * (v + rest)
check(137 * 137 + 137 + 2 == 18908 and float(const) < 19022.2 and round(lg(const), 2) == 14.22 and lg(const) - 512 < -497.7,
      f"18908 + 2 eta is at most {float(const):.2f} = 2^{lg(const):.4f}; per foreign file 2^{lg(const) - 512:.3f}, below 2^-497.7")
three = Fraction(comb(2**256, 3), 2**1024)
check(round(lg(three), 2) == -258.58 and round(float(8 + 2 * eta(2**64)[0]), 1) == 10.0 and 2 * 2 + 2 + 2 == 8,
      f"q_h = 2^256: binom(q_h, 3) 2^-1024 = 2^{lg(three):.2f}; with m <= 2, 8 + 2 eta, about 10")
u = 2**64
check(abs(lg(Fraction(u * (u - 1), 2**513)) + 385) < 0.001, f"2^64 key files: u(u-1)/2^513 = 2^{lg(Fraction(u * (u - 1), 2**513)):.4f}")
check(round(lg(N3)) == 288 and NN3 < N3 and Fraction(1, N3) + Fraction(1, 2**512) <= Fraction(1, NN3)
      and Fraction(2, 2**512) <= Fraction(1, NN3),
      f"three nonces: {lg(N3):.6f} bits of choice, N_3 triples. For a pair of files with one salt: one key file, one triple "
      f"of nonces or one tweak key, 1/N_3 + 2^-512; two key files, one MAC key or one tweak key, 2 2^-512; both at most "
      f"1/(2^96-3)^3, its share of the last term")
for e, expected in ((32, -481), (64, -417)):
    q = 2**e
    term = Fraction(q * (q - 1), 2 * NS * NN3)
    check(round(lg(term)) == expected, f"2^{e} files: q(q-1)/(2(2^256-1)(2^96-3)^3) = 2^{lg(term):.2f}")
q = int(2**272.5)
half = math.sqrt(2 * math.log(2) * NS * N3)
check(abs(lg(Fraction(q * (q - 1), 2 * NS * NN3))) < 0.01 and round(math.log2(half), 1) == 272.2
      and round(lg(Fraction(1, NS * N3))) == -544,
      f"that term reaches 1 at 2^272.5 files; a salt and three nonces drawn twice, 2^-544 for a pair, are an even chance "
      f"near 2^{math.log2(half):.2f} files")
check(3 * 2 + 15 <= 2**5 and round(512 - math.log2(21), 1) == 507.6,
      "3 sigma p/2^511 + 15 sigma (p + 3 sigma)/2^512 is at most 21 sigma (p + 3 sigma)/2^512, below sigma (p + 3 sigma)/2^507")
# The count of the three states of a block reached: over the blocks, the product of the calls of pi at their three
# inputs, and for each call of the inverse the products over two of them. With D the largest number of (block,
# stream) pairs at one input, p_f calls of pi and p_i of the inverse, it is at most D (p_f^3/27 + p_f^2 p_i/3),
# because the three inputs of a block differ, and that is at most D p^3/16 for p = p_f + p_i: checked on random
# cases, and with equality for D blocks on three inputs with p_f/3 calls each and p_i = p/4.


def three_states(calls, inverse, blks):
    """The count, D (p_f^3/27 + p_f^2 p_i/3) and D p^3/16."""
    D = max(sum(b.count(i) for b in blks) for i in range(len(calls)))
    pf = sum(calls)
    total = sum(calls[b[0]] * calls[b[1]] * calls[b[2]]
                + inverse * (calls[b[0]] * calls[b[1]] + calls[b[0]] * calls[b[2]] + calls[b[1]] * calls[b[2]])
                for b in blks)
    return total, D * (Fraction(pf**3, 27) + Fraction(pf**2 * inverse, 3)), Fraction(D * (pf + inverse) ** 3, 16)


rng = random.Random(130)
worst = Fraction(0)
for _ in range(3000):
    n_in = rng.randint(3, 9)
    calls = [rng.randint(0, 6) for _ in range(n_in)]
    inverse = rng.randint(0, 10)
    blks = [rng.sample(range(n_in), 3) for _ in range(rng.randint(1, 12))]
    total, middle, bound = three_states(calls, inverse, blks)
    if bound:
        worst = max(worst, total / bound)
    if not total <= middle <= bound:
        check(False, f"blocks {blks}, calls {calls}, {inverse} of the inverse: {total}, {middle}, {bound}")
total, middle, bound = three_states([2, 2, 2], 2, [[0, 1, 2], [1, 2, 0], [2, 0, 1], [0, 2, 1], [1, 0, 2]])
check(worst <= 1 and total == middle == bound == 160,
      f"3000 random cases of calls and blocks: the count at most D (p_f^3/27 + p_f^2 p_i/3) and D p^3/16, at most "
      f"{float(worst):.3f} of it; five blocks on three inputs with two calls each and two of the inverse: {total}, equal "
      f"to it")

print("4. The two counts, against the exact distribution of the largest number of equal draws")
cases, closest_tail, closest_mean = 0, (0, ""), (0, "")
for n in (3, 7, 15, 31, 63, 127, 255, 511, 1023):
    for q in (2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128):
        if q > 2 * n:
            continue
        top = q if q <= 16 else 9
        below = [Fraction(at_most(q, n, t), n**q) for t in range(top + 1)]  # P(largest <= t)
        at_least = [1 - below[t - 1] for t in range(1, top + 1)]  # P(largest >= t), t = 1 .. top
        for t in range(1, top + 1):
            union = min(Fraction(1), Fraction(comb(q, t), n ** (t - 1)))
            cases += 1
            if at_least[t - 1] > union:
                check(False, f"N = {n}, q = {q}: P({t} equal draws) = {float(at_least[t - 1])} above binom(q,t) N^-(t-1)")
            elif 2 <= t and union < 1 and at_least[t - 1] / union > closest_tail[0]:
                closest_tail = (at_least[t - 1] / union, f"N = {n}, q = {q}, t = {t}")
        for u in sorted({2, 3, 4, 5, 6, 8, top} & set(range(2, top + 1))):
            mean = sum(at_least[:u])  # E[min(u, largest)]: the largest number of key files with one salt
            bound = eta(q, u, n)[0]
            cases += 1
            if mean > bound:
                check(False, f"N = {n}, q = {q}, u = {u}: E = {float(mean)} above eta = {float(bound)}")
            elif bound < u and mean / bound > closest_mean[0]:
                closest_mean = (mean / bound, f"N = {n}, q = {q}, u = {u}: {float(mean):.4f} against {float(bound):.4f}")
check(not failed and cases == 1187, f"{cases} cases, none above its bound")
print(f"        closest: t equal draws {float(closest_tail[0]):.3f} of binom(q,t) N^-(t-1) where that is below 1 "
      f"({closest_tail[1]});")
print(f"        the expected largest number {float(closest_mean[0]):.3f} of eta where eta is below u ({closest_mean[1]})")

print("5. Sections 4 to 9")
t = 2**256
check(lg(Fraction(t * t, 2**768)) == lg(Fraction(t, 2**512)) == -256 and round(-256 - math.log2(math.sqrt(2 * math.pi)), 1) == -257.3,
      "section 7.7: work 2^256, t^2/2^768 = 2^-256, and 2^-256 sqrt(t/2^256)/2.5 = 2^-257.3; section 7.8: at a work of "
      "2^256 the two counts meet, t^2/2^768 = t/2^512 = 2^-256, and t/2^512 reaches 1 at 2^512")
check(round(lg(3 * 2**256), 1) == 257.6 and round(lg(6 * 2**256), 1) == 258.6 and 3 * 256 == 768 and 2 * 512 == 1024
      and lg(Fraction(2**768, 2**1024)) == -256 and lg(Fraction(2**768, 2**512)) == 256 and 768 // 2 == 384,
      "two blocks of a segment: 768 bits of key on 1024 bits, about 2^256 triples fit one block and 2^-256 a wrong one "
      f"both; pi at every key of three streams at one block, 3 2^256 = 2^{lg(3 * 2**256):.3f} calls, at two blocks "
      f"6 2^256 = 2^{lg(6 * 2**256):.3f}; 2^512 pairs (B, C) against a table of 2^256 keys A; 2^256 quantum iterations "
      "over the pairs, 2^384 over the triples")
check(27 - 8 == 19 and 27 - 2 == 25 and 27 - 16 == 11 and 2 ** (8 - 1) == 128 and 2**16 * 64 == 4 * 2**20
      and 2**2 * 64 == 256 and 2**8 * 64 == 16 * 1024,
      "a key makes 2^8, 2^2 or up to 2^16 blocks: 2^19, 2^25 and 2^11 times fewer than 2^27; 2^(n-1) = 128 pairs of "
      "counters that differ in one bit b < n at n = 8; segments of 16 KiB, 256 bytes and up to 4 MiB")
lengths = (len("GroovyChaCha 1.4.0 tweak") + 1 + 32 + 36, len("GroovyChaCha 1.4.0 mac") + 32,
           len("GroovyChaCha 1.4.0 segment AB") + 32 + 8, len("GroovyChaCha 1.4.0 segment C") + 32 + 8)
check(lengths == (93, 54, 69, 68) and max(lengths) <= 128 - 17 and 4 + 4 + 1 + 32 + 36 == 77 and 77 + 64 + 64 == 205
      and -(-(77 + 64 + 17) // 128) == 2 and 77 + 64 == 141 and 2 + 1 + 1 + 2 + 2 + 1 == 9,
      "the messages of 93, 54, 69 and 68 bytes fit one block of 128 with its padding; a header of 77 bytes, a body of at "
      "least 141, the smallest file 205 bytes; its header and block are two blocks of SHA-512, and a guess takes 9")
check(round(256 + 0.5, 1) == 256.5 and round(2 * 512 / 3) == 341 and 3 * 512 // 4 == 384 and round(512 / 3) == 171
      and round(256 - math.log2(math.sqrt(13)), 1) == 254.1 and 2**256 * 128 == 2**263 and 2**256 * 64 == 2**262,
      "l = n = 512: sqrt 2 2^256 = 2^256.5, 2^(2l/3) = 2^341, 2^(3l/4) = 2^384, 2^(n/3) = 2^171; 13 c^2/2^512 reaches 1 at "
      f"c = 2^{256 - math.log2(math.sqrt(13)):.2f}; 2^256 blocks of SHA-512 are 2^263 bytes, 2^256 tags 2^262 bytes")
lengths = [math.ceil(512 / math.log2(n)) for n in (95, 62, 16, 7776)]
check(lengths == [78, 86, 128, 40] and math.ceil(512 / 1.5) == 342,
      "512 bits take 78 printable characters, 86 letters and digits, 128 hexadecimal digits, 40 Diceware words, or 342 to "
      "512 characters of English text")

print("6. ChaCha20-Poly1305 beside the format (section 11.1)")
q = 2**32
for bits, expected in ((96, -33), (128, -65), (192, -129)):
    term = Fraction(q * (q - 1), 2 * 2**bits)
    check(round(lg(term)) == expected,
          f"2^32 files with random values of {bits} bits: q(q-1)/2^{bits + 1} = 2^{lg(term):.2f}")
half = math.sqrt(2 * math.log(2) * 2**96)
check(round(math.log2(half), 1) == 48.2,
      f"a random nonce of 96 bits drawn twice is an even chance near 2^{math.log2(half):.2f} files")
pmax = (2**32 - 1) * 64
check(pmax == 274877906880 and pmax + 16 == 274877906896,
      "RFC 8439: P_MAX = (2^32 - 1) 64 = 274,877,906,880 bytes, C_MAX = P_MAX + 16 = 274,877,906,896")
n_long = -(-(36 + pmax) // 16) + 1  # a header of 36 bytes, the blocks and the 16 bytes of the lengths
n_mib = 2**20 // 16
check(round(lg(n_long)) == 34 and round(lg(Fraction(n_long, 2**102))) == -68 and lg(Fraction(n_mib, 2**102)) == -86,
      f"a forged file of 16n bytes passes with n/2^102: n = 2^{lg(n_long):.6f} for the longest file, "
      f"2^{lg(Fraction(n_long, 2**102)):.2f}; n = 2^16 for 1 MiB, 2^-86")
levels = [256 - lg(d + 512) for d in range(1, 11)]
wide = 256 - lg(2**32 + 512)
at_delta = 256 - lg(d64 + 512)  # d as delta_3 of section 3.2 for 2^64 files in all
check(all(round(x, 1) == 247.0 for x in levels) and round(wide, 1) == 224.0 and round(at_delta, 1) == 247.0,
      f"p (d + 512)/2^256 reaches 1 at 2^{levels[0]:.3f} calls for d = 1, 2^{levels[-1]:.3f} for d = 10, "
      f"2^{at_delta:.3f} for d = delta_3 = {float(d64):.2f} of 2^64 files and 2^{wide:.3f} for d = 2^32")
check(lg(2**513) / 2 == 256.5, "(sigma_e + q_e)^2/2^513 reaches 1 at sigma_e + q_e = 2^256.5")

sys.exit(1 if failed else 0)
