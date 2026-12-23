#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The figures of the bounds (ANALYSIS.md, sections 2.1 and 3.1 to 3.3, and the sections that quote them).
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
#      draws, so for any way in which the files are shared among the key files.
#
# It needs Python 3 and nothing else, takes no argument and a few seconds, and exits with 1 if a figure
# is not what the analysis says.
#
#   tools/bound_figures.py

import math
import sys
from fractions import Fraction
from math import comb, factorial

failed = False
NS = 2**128 - 1  # the salts: the 128-bit values that are not all zero
NV = 2**96 - 1  # the nonces: the 96-bit values that are not all zero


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

sys.exit(1 if failed else 0)
