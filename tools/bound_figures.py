#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The figures of the bounds (ANALYSIS.md, sections 2.1, 3.1 to 3.5 and 11.1, and the sections that quote them).
# This script recomputes with exact arithmetic every number that the text gives for the bounds, and checks
# the counts that section 3.3 takes from a union bound against their exact distribution:
#
#   1. sections 2.1 and 3.1: the seconds of a year, the blocks of a year at 41 MB/s and the years of 2^128
#      blocks, the term of the salts for 2^32 files, and the work at which the terms of section 3.1 reach 1
#      for the blocks of a year;
#   2. section 3.2: the factor d of the blocks at one input for 2^40 files, the Poisson counts behind
#      M = 68, and the work at which the terms of each format reach 1;
#   3. section 3.3: the factors eta and delta and the level 2^256/max(eta, delta) for 2^32 to 2^96 files made
#      in all, the multicollision bound with 100! and with three evaluations, the constants of a foreign
#      file, the term of the key files, the share of a pair of files that pays for two key files with one
#      MAC key or one tweak key for a salt, and the term of a salt and a nonce drawn twice; and the figures
#      of sections 4, 7.1, 7.4 and 8.1 that come from these bounds;
#   4. the two counts: the expected largest number of key files that make a file with one salt, or of files
#      with one nonce, is at most the sum of which eta and delta are made, and t of q uniform draws among
#      N values are equal with probability at most binom(q, t) N^-(t-1). Both are checked against the
#      exact distribution of the largest number of equal draws, for N from 3 to 1023 values and up to 128
#      draws, so for any way in which the files are shared among the key files;
#   5. format 1.3.0 (sections 2.1, 3.4, 4, 5.7, 6, 7.7, 9 and 13): the blocks of a year, the terms of the
#      salts, the count of section 7.7 for three streams, the factors eta, eta' and delta_3 of section 3.4
#      and the levels at which its terms reach 1, the multicollision bound with 138!, the constants of a
#      foreign file, the share of a pair of files with one salt and the term of a salt and three nonces drawn
#      twice, the count of the blocks whose three states the calls of pi and its inverse reach, checked on
#      random cases against D p^3/16, the compressions of SHA-512, the figures of the generic attacks on
#      HMAC-SHA-512 and the length of a phrase of 512 bits;
#   6. ChaCha20-Poly1305 beside the formats (section 11.1): random nonces of 96 bits, and of 128 and 192 bits
#      for XChaCha20-Poly1305, drawn twice among 2^32 files, the even chance of a nonce of 96 bits drawn twice,
#      the limits P_MAX and C_MAX of RFC 8439, the probability n/2^102 of a forged file for the longest file
#      and for 1 MiB, and the levels at which the term p (d + 512)/2^256 and the term of the blocks of the
#      bound for many users of Degabriele et al. reach 1;
#   7. format 1.4.0 (sections 2.1, 3.5, 4, 5.7, 7.8, 8.2, 11.1 and 13): the blocks of a year at the three levels,
#      the levels at which the terms of the streams and of HMAC-SHA-512 of section 3.5 reach 1, the count of
#      section 7.7 for the blocks of a year at max, the calls, look-ups and memory of the meet-in-the-middle on
#      two blocks of a segment, the blocks of a key beside the 2^27 of the fewest of the published attacks, the
#      pairs of counters of a segment that differ in one bit, the sizes of the messages and the header, and the
#      compressions of SHA-512 of a file.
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
NS = 2**128 - 1  # the salts: the 128-bit values that are not all zero
NV = 2**96 - 1  # the nonces: the 96-bit values that are not all zero
NS3 = 2**256 - 1  # the salts of format 1.3.0
N3 = (2**96 - 1) * (2**96 - 2) * (2**96 - 3)  # the three nonces of a file of format 1.3.0: not zero, all different
NN3 = (2**96 - 3) ** 3  # below N3: the last term of the bound of format 1.3.0 (section 3.4)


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
    """The sum of section 3.3, over t = 1 .. u of min(1, q^t / (t! n^(t-1))), and an upper bound of what is
    left of it when u is unbounded: (value, bound of the rest). With n = 2^128 - 1 it is eta; with
    n = 2^96 - 1 and u = q it is delta for files of up to 2^32 blocks."""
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


def delta(q, n_blocks=1):
    """delta of section 3.3 for q files made in all, with at most n_blocks blocks in one file. The sum runs
    to t = q, where its terms are long below 2^-200 for the numbers of files of this script."""
    v, rest = eta(q, None, NV)
    return (v + rest) * -(-n_blocks // 2**32), v * -(-n_blocks // 2**32)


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


def poisson_tail(k, terms=200):
    """P(X >= k) for X with the Poisson distribution of mean 1."""
    return sum(Fraction(1, factorial(i)) for i in range(k, k + terms)) / Fraction(math.e)


print("1. Sections 2.1 and 3.1")
year = Fraction(36525 * 86400, 100)
blocks = Fraction(41 * 10**6, 32) * year
check(round(lg(year), 1) == 24.9, f"a year has {int(year)} seconds, 2^{lg(year):.3f}")
check(round(41e6 / 32 / 1e6, 1) == 1.3 and round(lg(blocks), 1) == 45.2,
      f"41 MB/s are {41e6 / 32:.0f} blocks of 32 bytes a second, 2^{lg(blocks):.3f} in a year")
check(round(lg(Fraction(2**128) / blocks), 1) == 82.8 and 2**128 * 32 == 2**133,
      f"2^128 blocks, 2^133 bytes, take 2^{lg(Fraction(2**128) / blocks):.3f} years of one core")
q = 2**32
salts = Fraction(q * (q - 1), 2 * NS)
check(round(lg(salts)) == -65, f"a salt drawn twice among 2^32 files: q(q-1)/(2(2^128-1)) = 2^{lg(salts):.2f}")
check(round(256 - lg(blocks)) == 211,
      f"(sigma + 2q + q_d) t/2^256 for the blocks of a year, with q and q_d far below sigma: 1 at t = 2^{256 - lg(blocks):.2f}")

print("2. Section 3.2")
q = 2**40
d = 1 + Fraction(q * (q - 1), 2 * NV)
check(round(lg(d - 1)) == -17, f"2^40 files of up to 2^32 blocks: d = 1 + 2^{lg(d - 1):.2f}, about 1")
pairs = 2**64 * 2**256
at68, at67 = pairs * poisson_tail(68), pairs * poisson_tail(67)
check(at68 < 1 and round(at67) == 22,
      f"of 2^64 * 2^256 counts with mean 1, {float(at68):.2f} are expected at 68 or more and {float(at67):.1f} at 67 or more")
check(round(256 - lg(70)) == 250 and round(256 - lg(4)) == 254,
      f"70 t/2^256 reaches 1 at t = 2^{256 - lg(70):.2f}, about 2^250; 4 t/2^256 at 2^254")

print("3. Section 3.3")
# files in all: eta, delta, 2^256/max(eta, delta), as the table of section 3.3 gives them
table = ((32, "1 + 2^-65", "1 + 2^-33", "256.0"), (44, "1 + 2^-41", "1.002", "256.0"), (48, "1 + 2^-33", "1.5", "255.4"),
         (64, "1.5", "2.17", "254.9"), (80, "2.0", "5.0", "253.7"), (96, "3.04", "27.3", "251.2"))


def shown(x, text):
    """x as the table shows it: 1 + 2^-e, or a decimal with as many places as text has."""
    if text.startswith("1 + 2^"):
        return f"1 + 2^{round(lg(x - 1))}"
    places = len(text.split(".")[1]) if "." in text else 0
    return f"{float(x):.{places}f}"


for e, eta_text, delta_text, level_text in table:
    v, _ = eta(2**e)
    dl, _ = delta(2**e)
    level = 256 - lg(max(v, dl))
    ok = shown(v, eta_text) == eta_text and shown(dl, delta_text) == delta_text and f"{level:.1f}" == level_text
    check(ok, f"2^{e} files in all: eta = {shown(v, eta_text)} ({float(v):.6f}), delta = {shown(dl, delta_text)} "
              f"({float(dl):.6f}), 2^256/max(eta, delta) = 2^{level:.3f}")
v64, _ = eta(2**64)
dl64, _ = delta(2**64)
d64 = 1 + Fraction(2**64 * (2**64 - 1), 2 * NV)
check(round(lg(d64 - 1)) == 31 and dl64 < d64,
      f"2^64 files: delta = {float(dl64):.4f}, where d of section 3.2 is 1 + 2^{lg(d64 - 1):.2f}")

def below_d(e):
    q = int(2 ** (e / 4))
    return delta(q)[0] < 1 + Fraction(q * (q - 1), 2 * NV)


first = next(e for e in range(4 * 40, 4 * 60) if below_d(e))
check(first <= 4 * 49 and all(below_d(e) for e in range(first, 4 * 96 + 1)),
      f"delta is below d of section 3.2 from 2^{first / 4} files on, and up to 2^96 at least")
check(delta(2**64, 2**33)[0] == 2 * dl64, "files of 2^33 blocks, 256 GiB: delta doubles")
v, rest = eta(NS)
check(v + rest <= Fraction(3404, 100) and round(256 - lg(v + rest), 1) >= 250.9,
      f"below 2^128 files: eta at most {float(v + rest):.6f}, at most 34.04, and 2^256/eta at least 2^{256 - lg(v + rest):.2f}")
check(all(eta(q2, u)[0] <= eta(q2)[0] + eta(q2)[1] for q2 in (2**64, 2**96) for u in (1, 2, 5, 40)) and eta(2**64, 1)[0] == 1,
      "eta for u key files is at most eta for any number, and 1 for one key file")
check(factorial(34) < NS < factorial(35),
      f"34! = 2^{lg(factorial(34)):.2f} is below 2^128 - 1 and 35! = 2^{lg(factorial(35)):.2f} above it")
check(lg(factorial(100)) > 524.7 and lg(Fraction(2**256, factorial(100))) < -268,
      f"100! = 2^{lg(factorial(100)):.2f}, above 2^524.7; 2^256/100! = 2^{lg(Fraction(2**256, factorial(100))):.2f}, below 2^-268")
qh = 2**256
union = Fraction(comb(qh, 100), 2 ** (256 * 99))
check(union <= Fraction(2**256, factorial(100)), "binom(2^256, 100) 2^(-256*99) is at most 2^256/100!")
qh = 2**128
three = Fraction(comb(qh, 3), 2**512)
check(three < Fraction(1, 2**130), f"q_h = 2^128: binom(q_h, 3) 2^-512 = 2^{lg(three):.2f}, below 2^-130")
v, rest = eta(NS)
const = 9902 + 2 * (v + rest)
check(lg(const) < 13.3 and lg(const) - 256 < -242.7 and 9902 == 99 * 99 + 99 + 2,
      f"9902 + 2 eta is at most {float(const):.2f} = 2^{lg(const):.4f}, below 2^13.3; per file 2^{lg(const) - 256:.3f}, "
      f"below 2^-242.7")
check(round(float(8 + 2 * v64), 2) == 11.0 and 2 * 2 + 2 + 2 == 8,
      f"q_h <= 2^128, 2^64 files: with m <= 2, 8 + 2 eta = {float(8 + 2 * v64):.6f}, about 11")
u = 2**64
check(abs(lg(Fraction(u * (u - 1), 2**257)) + 129) < 0.001, f"2^64 key files: u(u-1)/2^257 = 2^{lg(Fraction(u * (u - 1), 2**257)):.6f}")
q = NS
mac = Fraction(q * (q - 1), 2**257 * NS)
check(mac < Fraction(1, 2**128), f"two key files with one MAC key, below 2^128 files: q(q-1)/(2^257 (2^128-1)) = 2^{lg(mac):.6f}")
check(Fraction(2, 2**256 * NS) <= Fraction(1, NS * NV),
      "one MAC key and one tweak key for a salt of two key files, 2 * 2^-256/(2^128-1) for a pair of files, is at most "
      "its share 1/((2^128-1)(2^96-1)) of the term of a salt and a nonce drawn twice")
for e, expected in ((32, -161), (64, -97), (112, -1)):
    q = 2**e
    term = Fraction(q * (q - 1), 2 * NS * NV)
    check(round(lg(term)) == expected, f"2^{e} files: q(q-1)/(2(2^128-1)(2^96-1)) = 2^{lg(term):.2f}")
q = int(2**112.5)
term = Fraction(q * (q - 1), 2 * NS * NV)
check(abs(lg(term)) < 0.01, f"the term of a salt and a nonce drawn twice reaches 1 at 2^112.5 files: 2^{lg(term):.4f}")
half = math.sqrt(2 * math.log(2) * NV)
check(round(math.log2(half), 1) == 48.2, f"two of the files have one nonce with an even chance near 2^{math.log2(half):.2f} files")
check(256 - 96 - 128 == 32 and round(lg(Fraction(NS * NV, 2**224)), 6) == 0,
      "two files of one key file have one salt and one nonce with probability 1/((2^128-1)(2^96-1)), about 2^-224")
vt, _ = eta(8, 8, 7)
check(f"{float(vt):.2f}" == "3.64", f"the toy: eight key files or files among seven salts or nonces, eta = delta = {float(vt):.4f}")
check(f"{(512 + 8) / 2**12:.2f}" == "0.13" and f"{float(vt) * (512 + 8) / 2**12:.2f}" == "0.46",
      f"the toy search with q_h at most 520: q_h/2^12 = {(512 + 8) / 2**12:.4f}, eta q_h/2^12 = {float(vt) * 520 / 2**12:.4f}")

def omega(qb):
    """The factor of p for files of format 1.0.0 (section 3.3): 1 plus the sum over t of
    min(1, q_b^t / (t! 2^(256 (t-1)))), which bounds the expected largest number of q_b evaluations of R at
    one message that give one value: (value, bound of the rest of the sum)."""
    v, rest = eta(qb, None, 2**256)
    return 1 + v, rest


print("        files of format 1.0.0")
v, rest = omega(2**120)
check(round(lg(v - 2)) == -17 and rest < Fraction(1, 2**190), f"q_b = 2^120: omega = 2 + 2^{lg(v - 2):.2f}")
for e, text in ((128, "2.50"), (192, "4.04")):
    v, rest = omega(2**e)
    check(f"{float(v + rest):.2f}" == text, f"q_b = 2^{e}: omega = {float(v + rest):.4f}")
v, rest = omega(2**256)
check(factorial(57) < 2**256 < factorial(58) and 58 < v + rest < Fraction(581, 10),
      f"q_b = 2^256: omega = {float(v + rest):.3f}; 57! = 2^{lg(factorial(57)):.2f} is below 2^256 and 58! = "
      f"2^{lg(factorial(58)):.2f} above it")
om = omega(2**120)[0]
for e, level in ((32, "255.0"), (44, "255.0"), (48, "254.4"), (64, "253.9")):
    de, et = delta(2**e)[0], sum(eta(2**e))
    worst = max(et, om * de)
    check(f"{256 - lg(worst):.1f}" == level, f"2^{e} files of format 1.0.0, q_b at most 2^120: 2^256/max(eta, omega delta) = "
                                             f"2^{256 - lg(worst):.2f}")
check(f"{(1 + 1 + 32 * 32 / (2 * 2**12)):.3f}" == "2.125" and Fraction(2 * 256, 2**12) == Fraction(1, 8),
      "the toy: 32 guesses among 2^12 keys give omega = 2.125, and 2 p/2^12 = 0.125 for p = 256")
q1 = 2**64
check(abs(lg(Fraction(q1 * (q1 - 1), 2**257)) + 129) < 0.001, "2^64 files of format 1.0.0: q_1(q_1-1)/2^257 = 2^-129")
check(Fraction(2**60 * 2**128 * 2**128, 2**512) == Fraction(2**60 * 2**128, 2**384),
      "sigma_1 p q_b/2^512 is sigma_1 p/2^384 at q_b = 2^128")
print("        section 7.4")
q = 2**32
check(round(lg(Fraction(q * q, 2**129))) == -65 and round(lg(Fraction(q * q, 2**225))) == -161,
      "section 7.4: 2^32 files of one key file: N^2/2^129 = 2^-65, N^2/2^225 = 2^-161")
half = math.sqrt(2 * math.log(2) * NS)
check(round(math.log2(half)) == 64, f"section 7.4: a salt drawn twice is an even chance near 2^{math.log2(half):.2f} files")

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
check(not failed, f"{cases} cases, none above its bound")
print(f"        closest: t equal draws {float(closest_tail[0]):.3f} of binom(q,t) N^-(t-1) where that is below 1 "
      f"({closest_tail[1]});")
print(f"        the expected largest number {float(closest_mean[0]):.3f} of eta where eta is below u ({closest_mean[1]})")

print("5. Format 1.3.0")
rate = Fraction(16 * 2**20 * 1000, 448)  # 16 MiB encrypted in 0.448 s (section 13)
blocks3 = rate / 64 * year
check(round(float(rate) / 1e6) == 37 and round(float(rate / 64), -3) == 585000 and round(lg(blocks3), 1) == 44.1,
      f"16 MiB in 0.448 s: {float(rate) / 1e6:.2f} MB/s, {float(rate / 64):.0f} blocks of 64 bytes a second, "
      f"2^{lg(blocks3):.3f} in a year")
for e, expected in ((32, -193), (64, -129)):
    q = 2**e
    term = Fraction(q * (q - 1), 2 * NS3)
    check(round(lg(term)) == expected, f"2^{e} files: a salt drawn twice, q(q-1)/(2(2^256-1)) = 2^{lg(term):.2f}")
half = math.sqrt(2 * math.log(2) * NS3)
check(round(math.log2(half), 1) == 128.2, f"a salt of 256 bits drawn twice is an even chance near 2^{math.log2(half):.2f} files")
print("        section 3.4, the bound as in section 3.1")
check(round(256 - lg(blocks3)) == 212, f"sigma t/2^256 for the blocks of a year reaches 1 at t = 2^{256 - lg(blocks3):.2f}")
check(round(512 - lg(2 * blocks3)) == 467,
      f"2q t/2^512 for files of one block, the blocks of a year, reaches 1 at t = 2^{512 - lg(2 * blocks3):.2f}")
print("        section 7.7, the keys that fit a block")
sd = math.sqrt(2 / math.pi) / 2 * 2**-128
check(round(math.log2(sd), 1) == -129.3 and f"{math.sqrt(2 * math.pi):.1f}" == "2.5",
      f"N(z) of 2^256 +- 2^128: the count over all triples shows sqrt(2/pi)/2 2^-128 = 2^{math.log2(sd):.3f} per block; "
      f"sqrt(2 pi) = {math.sqrt(2 * math.pi):.4f}")
check(round(lg(blocks3) + math.log2(sd), 1) == -85.3,
      f"2^-129.3 per block for the blocks of a year: 2^{lg(blocks3) + math.log2(sd):.2f}")
t = 2**256
check(lg(Fraction(t * t, 2**768)) == -256 and round(-256 - math.log2(math.sqrt(2 * math.pi)), 1) == -257.3,
      "work 2^256: t^2/2^768 = 2^-256, and 2^-256 sqrt(t/2^256)/2.5 = 2^-257.3")
print("        section 3.4, the bound as in section 3.3")
table3 = ((32, "1 + 2^-193", "1 + 2^-30", "257.3"), (44, "1 + 2^-169", "1.02", "257.3"), (48, "1 + 2^-161", "2.0", "257.0"),
          (64, "1 + 2^-129", "3.0", "256.8"), (80, "1 + 2^-97", "6.0", "256.5"))
for e, eta_text, delta_text, level_text in table3:
    v = sum(eta(2**e, None, NS3))
    d3 = sum(eta(3 * 2**e, None, NV))
    level = (772 - lg(d3)) / 3
    ok = shown(v, eta_text) == eta_text and shown(d3, delta_text) == delta_text and f"{level:.1f}" == level_text
    check(ok, f"2^{e} files in all: eta' = {shown(v, eta_text)}, delta_3 = {shown(d3, delta_text)} ({float(d3):.6f}), "
              f"(2^772/delta_3)^(1/3) = 2^{level:.3f}")
v = sum(eta(2**128, None, NS3))
check(f"{float(v):.2f}" == "1.50" and round(512 - lg(v), 1) == 511.4, f"2^128 files: eta' = {float(v):.4f}, 2^512/eta' = 2^{512 - lg(v):.2f}")
check(16 * 2**768 == 2**772 and round(772 / 3, 2) == 257.33,
      f"p^3/(16 2^768) = p^3/2^772 reaches 1 at p = 2^{772 / 3:.3f}")
v, rest = eta(NS3, None, NS3)
check(factorial(57) < NS3 < factorial(58) and v + rest < Fraction(5706, 100),
      f"below 2^256 files: eta and eta' at most {float(v + rest):.4f}, below 57.06; 57! = 2^{lg(factorial(57)):.2f}, "
      f"58! = 2^{lg(factorial(58)):.2f}")
m3 = 138
union = Fraction(comb(2**512, m3), 2 ** (512 * (m3 - 1)))
check(union <= Fraction(2**512, factorial(m3)) and lg(Fraction(2**512, factorial(m3))) < -274
      and lg(Fraction(2**512, factorial(m3 - 1))) > -268,
      f"binom(2^512, 138) 2^(-512*137) <= 2^512/138! = 2^{lg(Fraction(2**512, factorial(m3))):.2f}, below 2^-274 "
      f"(137! gives 2^{lg(Fraction(2**512, factorial(m3 - 1))):.2f})")
const3 = 137 * 137 + 137 + 2 + 2 * (v + rest)
check(137 * 137 + 137 + 2 == 18908 and lg(const3) - 512 < -497.7,
      f"18908 + 2 eta is at most {float(const3):.2f} = 2^{lg(const3):.4f}; per foreign file 2^{lg(const3) - 512:.3f}, below 2^-497.7")
three3 = Fraction(comb(2**256, 3), 2**1024)
check(lg(three3) < -258, f"q_h = 2^256: binom(q_h, 3) 2^-1024 = 2^{lg(three3):.2f}, below 2^-258; then 8 + 2 eta, about 10")
u = 2**64
check(abs(lg(Fraction(u * (u - 1), 2**513)) + 385) < 0.001, f"2^64 key files: u(u-1)/2^513 = 2^{lg(Fraction(u * (u - 1), 2**513)):.4f}")
check(round(lg(N3)) == 288 and NN3 < N3 and Fraction(1, N3) + Fraction(1, 2**512) <= Fraction(1, NN3)
      and Fraction(2, 2**512) <= Fraction(1, NN3),
      f"three nonces: {lg(N3):.6f} bits of choice, N_3 triples. For a pair of files with one salt: one key file, one triple "
      f"of nonces or one tweak key, 1/N_3 + 2^-512; two key files, one MAC key or one tweak key, 2 2^-512; both at most "
      f"1/(2^96-3)^3, its share of the last term")
for e, expected in ((32, -481), (64, -417)):
    q = 2**e
    term = Fraction(q * (q - 1), 2 * NS3 * NN3)
    check(round(lg(term)) == expected, f"2^{e} files: q(q-1)/(2(2^256-1)(2^96-3)^3) = 2^{lg(term):.2f}")
q = int(2**272.5)
half = math.sqrt(2 * math.log(2) * NS3 * N3)
check(abs(lg(Fraction(q * (q - 1), 2 * NS3 * NN3))) < 0.01 and round(math.log2(half), 1) == 272.2,
      f"that term reaches 1 at 2^272.5 files; a salt and three nonces drawn twice, q(q-1)/(2(2^256-1) N_3), are an even "
      f"chance near 2^{math.log2(half):.2f} files")
check(3 * 2 + 15 <= 2**5 and round(512 - math.log2(21), 1) == 507.6,
      "3 sigma p/2^511 + 15 sigma (p + 3 sigma)/2^512 is at most 21 sigma (p + 3 sigma)/2^512, below sigma (p + 3 sigma)/2^507")
# The count of the three states of a block reached: over the blocks, the product of the calls of pi at their three
# inputs, and for each call of the inverse the products over two of them. With D the largest number of (block,
# stream) pairs at one input, p_f calls of pi and p_i of the inverse, it is at most D (p_f^3/27 + p_f^2 p_i/3),
# because the three inputs of a block differ, and that is at most D p^3/16 for p = p_f + p_i: checked on random
# cases, and with equality for D blocks on three inputs with p_f/3 calls each and p_i = p/4.
def three_states(calls, inverse, blocks):
    """The count, D (p_f^3/27 + p_f^2 p_i/3) and D p^3/16."""
    D = max(sum(b.count(i) for b in blocks) for i in range(len(calls)))
    pf = sum(calls)
    total = sum(calls[b[0]] * calls[b[1]] * calls[b[2]]
                + inverse * (calls[b[0]] * calls[b[1]] + calls[b[0]] * calls[b[2]] + calls[b[1]] * calls[b[2]])
                for b in blocks)
    return total, D * (Fraction(pf**3, 27) + Fraction(pf**2 * inverse, 3)), Fraction(D * (pf + inverse) ** 3, 16)


rng = random.Random(130)
worst = Fraction(0)
for _ in range(3000):
    n_in = rng.randint(3, 9)
    calls = [rng.randint(0, 6) for _ in range(n_in)]
    inverse = rng.randint(0, 10)
    blocks = [rng.sample(range(n_in), 3) for _ in range(rng.randint(1, 12))]
    total, middle, bound = three_states(calls, inverse, blocks)
    if bound:
        worst = max(worst, total / bound)
    if not total <= middle <= bound:
        check(False, f"blocks {blocks}, calls {calls}, {inverse} of the inverse: {total}, {middle}, {bound}")
total, middle, bound = three_states([2, 2, 2], 2, [[0, 1, 2], [1, 2, 0], [2, 0, 1], [0, 2, 1], [1, 0, 2]])
check(worst <= 1 and total == middle == bound == 160,
      f"3000 random cases of calls and blocks: the count at most D (p_f^3/27 + p_f^2 p_i/3) and D p^3/16, at most "
      f"{float(worst):.3f} of it; five blocks on three inputs with two calls each and two of the inverse: {total}, equal "
      f"to it")
print("        sections 5.7, 6, 9 and 13")
counts = [13 + 2 * n + 2 * -(-n // 2) + -(-(93 + 64 * n) // 128) for n in (1, 3)]
check(counts == [19, 26] and 76 + 64 + 64 == 204 and -(-(76 + 64 + 17) // 128) == 2 and 2 + 1 + 1 + 2 + 2 + 1 == 9
      and max(24 + 32 + 36, 22 + 32, 27 + 32 + 8, 26 + 32 + 8) == 92 <= 128 - 17,
      "SHA-512 compressions of a file: 19 for one block, 26 for three; the smallest file has 204 bytes; a guess takes 9; "
      "the messages of 92, 54, 67 and 66 bytes fit one block of 128 with its padding")
check(round(256 + 0.5, 1) == 256.5 and round(2 * 512 / 3) == 341 and 3 * 512 // 4 == 384 and round(512 / 3) == 171
      and round(256 - math.log2(math.sqrt(13)), 1) == 254.1 and 2**256 * 128 == 2**263 and 2**256 * 64 == 2**262,
      "l = n = 512: sqrt 2 2^256 = 2^256.5, 2^(2l/3) = 2^341, 2^(3l/4) = 2^384, 2^(n/3) = 2^171; 13 c^2/2^512 reaches 1 at "
      f"c = 2^{256 - math.log2(math.sqrt(13)):.2f}; 2^256 blocks of SHA-512 are 2^263 bytes, 2^256 tags 2^262 bytes")
lengths = [math.ceil(512 / math.log2(n)) for n in (95, 62, 16, 7776)]
check(lengths == [78, 86, 128, 40] and math.ceil(512 / 1.5) == 342,
      "512 bits take 78 printable characters, 86 letters and digits, 128 hexadecimal digits, 40 Diceware words, or 342 to "
      "512 characters of English text")

print("6. ChaCha20-Poly1305 beside the formats (section 11.1)")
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
at_delta = 256 - lg(dl64 + 512)  # d as delta of section 3.3 for 2^64 files in all
check(all(round(x, 1) == 247.0 for x in levels) and round(wide, 1) == 224.0 and round(at_delta, 1) == 247.0,
      f"p (d + 512)/2^256 reaches 1 at 2^{levels[0]:.3f} calls for d = 1, 2^{levels[-1]:.3f} for d = 10, "
      f"2^{at_delta:.3f} for d = delta = {float(dl64):.2f} of 2^64 files and 2^{wide:.3f} for d = 2^32")
check(lg(2**513) / 2 == 256.5, "(sigma_e + q_e)^2/2^513 reaches 1 at sigma_e + q_e = 2^256.5")

print("7. Format 1.4.0")
speeds = (("max", 0, 346, "48", 758000, 44.4), ("high", 5, 86, "195", 3048000, 46.5), ("medium", 8, 79, "212", 3318000, 46.6))
blocks4 = {}
for name, n, ms, mbs, per_second, per_year in speeds:
    r = Fraction(16 * 2**20 * 1000, ms)  # 16 MiB in ms milliseconds (section 13)
    blocks4[name] = r / 64 * year
    check(f"{float(r) / 1e6:.0f}" == mbs and abs(float(r / 64) - per_second) < 0.01 * per_second
          and round(lg(blocks4[name]), 1) == per_year,
          f"{name}: 16 MiB in 0.{ms:03d} s, {float(r) / 1e6:.2f} MB/s, {float(r / 64):.0f} blocks of 64 bytes a second, "
          f"2^{lg(blocks4[name]):.3f} in a year")
med = blocks4["medium"]
check(round(256 - lg(med / 256), 1) == 217.4 and round(256 - lg(med), 1) == 209.4 and round(512 - lg(2 * med), 1) == 464.4,
      f"medium, the blocks of a year: sigma_s t/2^256 reaches 1 at t = 2^{256 - lg(med / 256):.2f} in segments of 256 "
      f"blocks and at 2^{256 - lg(med):.2f} for files of one block; 2q t/2^512 for files of one block at 2^{512 - lg(2 * med):.2f}")
check(round(lg(blocks4["max"]) + math.log2(sd), 1) == -84.9,
      f"max: 2^-129.3 per block for the blocks of a year, 2^{lg(blocks4['max']) + math.log2(sd):.2f}")
check(round(lg(6 * 2**256), 1) == 258.6 and lg(Fraction(2**256 * 2**256)) == 512 and 3 * 256 == 768 and 2 * 512 == 1024
      and lg(Fraction(2**768, 2**1024)) == -256 and lg(Fraction(2**768, 2**512)) == 256 and 768 // 2 == 384,
      "two blocks of a segment: 768 bits of key on 1024 bits, about 2^256 triples fit one block and 2^-256 a wrong one "
      f"both; pi at every key of three streams at two blocks, 6 2^256 = 2^{lg(6 * 2**256):.3f} calls; 2^512 pairs (B, C) "
      "against a table of 2^256 keys A; 2^256 quantum iterations over the pairs, 2^384 over the triples")
t = 2**256
check(lg(Fraction(t * t, 2**768)) == lg(Fraction(t, 2**512)) == -256,
      "at a work of 2^256 the two counts meet: t^2/2^768 = t/2^512 = 2^-256; t/2^512 reaches 1 at 2^512")
check(27 - 8 == 19 and 27 - 5 == 22 and 27 - 16 == 11 and 2 ** (8 - 1) == 128 and 2**16 * 64 == 4 * 2**20
      and 2**5 * 64 == 2 * 1024 and 2**8 * 64 == 16 * 1024,
      "a key makes 2^8, 2^5 or up to 2^16 blocks: 2^19, 2^22 and 2^11 times fewer than 2^27; 2^(n-1) = 128 pairs of "
      "counters that differ in one bit b < n at n = 8; segments of 16 KiB, 2 KiB and up to 4 MiB")
lengths = (len("GroovyChaCha 1.4.0 tweak") + 1 + 32 + 36, len("GroovyChaCha 1.4.0 mac") + 32,
           len("GroovyChaCha 1.4.0 segment AB") + 32 + 8, len("GroovyChaCha 1.4.0 segment C") + 32 + 8)
check(lengths == (93, 54, 69, 68) and max(lengths) <= 128 - 17 and 4 + 4 + 1 + 32 + 36 == 77 and 77 + 64 + 64 == 205
      and -(-(77 + 64 + 17) // 128) == 2,
      "the messages of 93, 54, 69 and 68 bytes fit one block of 128 with its padding; a header of 77 bytes, the "
      "smallest file 205 bytes, its header and block two blocks of SHA-512 for a guess")


def compressions140(blocks, n):
    segments = -(-blocks // 2**n)
    return 13 + 2 * segments + 2 * -(-segments // 2) + -(-(94 + 64 * blocks) // 128)


counts = [compressions140(1, 8), compressions140(3, 8), compressions140(300, 8), compressions140(300, 5),
          compressions140(300, 0)]
check(counts == [19, 20, 170, 194, 1064] and 19150 // 64 + 1 == 300 and 77 + 64 * 300 + 64 == 19341
      and all(compressions140(b, 0) == 13 + 2 * b + 2 * -(-b // 2) + -(-(94 + 64 * b) // 128) for b in range(1, 50)),
      "SHA-512 compressions of a file of format 1.4.0: 19 for one block, 20 for three blocks at n = 8, and for the 300 "
      "blocks of segments.txt (19150 bytes, files of 19341) 170 at n = 8, 194 at n = 5 and 1064 at n = 0")
mib = 2**20 // 64 + 1
big = [compressions140(mib, n) for n in (8, 5, 0)]
check(mib == 16385 and big == [8403, 9747, 57363] and [-(-mib // 2**n) for n in (8, 5, 0)] == [65, 513, 16385]
      and 77 + 64 * mib + 64 == 1048781 and [round(0.5 + 3 / 2**n, 2) for n in (8, 5, 0)] == [0.51, 0.59, 3.5]
      and round(3 / 2**5, 3) == 0.094,
      "1 MiB of message: 16385 blocks in 65, 513 and 16385 segments, a file of 1048781 bytes, and "
      f"{big[0]}, {big[1]} and {big[2]} compressions at n = 8, 5 and 0; per block 0.5 + 3/2^n: 0.51, 0.59, 3.5")
check(round(3 / 2**8, 3) == 0.012 and round(346 / 79, 1) == 4.4,
      f"keys of a segment: 3/2^8 = {3 / 2**8:.4f} compressions for a block at medium; 0.346 s / 0.079 s = "
      f"{346 / 79:.2f}")
portable = {"medium": 140, "high": 146, "max": 408}
rates = {name: 16 * 2**20 / ms / 1000 for name, ms in portable.items()}
check([f"{rates[x]:.0f}" for x in ("medium", "high", "max")] == ["120", "115", "41"] and round(140 / 79, 1) == 1.8,
      "with the portable ChaCha20 code, 16 MiB in 0.140 s, 0.146 s and 0.408 s: "
      + ", ".join(f"{x} {rates[x]:.2f} MB/s" for x in ("medium", "high", "max"))
      + f"; the vector code {140 / 79:.2f} times as fast at medium")
old = {"1.3.0": 341, "1.2.0": 317, "1.0.0": 328}
reads = {f: 16 * 2**20 / ms / 1000 for f, ms in old.items()}
check([f"{reads[f]:.0f}" for f in ("1.3.0", "1.2.0", "1.0.0")] == ["49", "53", "51"],
      "decryption of 16 MiB of the older formats in 0.341 s, 0.317 s and 0.328 s: "
      + ", ".join(f"format {f} {reads[f]:.2f} MB/s" for f in ("1.3.0", "1.2.0", "1.0.0")))

sys.exit(1 if failed else 0)
