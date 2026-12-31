#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The format at toy sizes (ANALYSIS.md, sections 3.3 to 3.5). It is the model of that section with small numbers in
# the place of 256, 128 and 96: a keyed random function R with keys and values of k bits in the place of
# HMAC-SHA-256, and a random permutation pi in the place of the 20 rounds of ChaCha20, on a state of
# a + k + c + v bits: a field of a bits for the constants, a key of k bits, a counter of c bits and a nonce
# of v bits. The block function is pi(x) + x, added field by field, and a block of the format is XORed with
# its first a + k/2 bits, the field of the constants and the first half of the key, as a block of 32 bytes
# is XORed with the words 0 to 7 of a keystream block. Salts have s bits, and salts and nonces are
# drawn among the values that are not 0. A key file makes a file of format 1.2.0 as section 1 says: the
# keys of the salt from R under its key at the messages of the format and the salt (tweak, mac, pad); the
# tweak of a block from R under the tweak key at a message with the salt and the number of the block; the
# tweak as the key of the block function, with the number of the block modulo 2^c as the counter and the
# nonce of the file; and the tag from R under the MAC key over the body, which holds the format, the salt,
# the nonce and the blocks. A file submitted, of format 1.2.0 or 1.0.0, is checked under the key of the key
# file that it is submitted to, with the keys of its format, and decrypted if its tag checks. The
# randomness of a run is drawn value by value from a seed, so that two worlds of the derivation can run
# on the same randomness and be compared answer by answer.
#
# The attacker of parts 1 to 4 makes files with every key file; submits files of other key files,
# altered files, files of both formats with any salt, and files built from keys that it derived from a
# guess; evaluates R at the messages of the keys, of the tweaks of both formats and at bodies, under
# guesses and under values that it got; and calls pi and its inverse at the nonces of the files, with keys
# that it computed or guessed. There are three salts, three nonces and a counter of one bit, so files share
# salts within a key file and between key files, files share nonces, key files make the salts of foreign
# files submitted to them before, and blocks of one file share a counter.
#
#   1. Steps 1 to 3 of section 3.3. World 0 with the checks of the files submitted made at the end of the
#      run runs alike with world 0 until a file passes its check. With R programmed from the first file of
#      an instance (a key file and a salt that it makes) to rho_j and mu_(j,s), where a point that the
#      attacker evaluated before keeps its value, it runs alike with world 3 unless one of the events of
#      the derivation happens: the attacker evaluates R under the key of a key file at a message of format
#      1.2.0 with a salt that the key file makes, or under the MAC key of an instance at a body of format
#      1.2.0 with its salt, before or after the key file makes the salt; two key files have one key; two
#      key files that make one salt have one MAC key for it. The frequency of each event in world 3 is set
#      beside the count of the derivation for it.
#   2. Step 4a. World 3 with R programmed from the first file of an instance at its tweaks, to theta_(j,s),
#      runs alike with world 4a unless the attacker evaluates R under the tweak key of an instance at a
#      message with its salt, or two key files that make one salt have one tweak key for it.
#   3. Step 4b. World 4a with pi drawn value by value runs alike with world 4 unless the attacker calls pi
#      at the state of a block, or its inverse at the value of pi there; two blocks have one state; or pi
#      draws a value that it has taken: an answer to a call that is the state or the value of a block, or
#      a value of a block that pi has given before.
#   4. The checks find a wrong derivation: a world 3 with one function for every salt, an event list of
#      steps 1 to 3 that counts only the evaluations made after the key file makes the salt, a world 4a
#      with one function for every file, and step 4b without the event of two blocks with one state each
#      leave runs that differ without an event of their lists.
#   5. Attacks in the real and the ideal world, set beside the terms of the bound at these sizes: a key
#      search at the salt that the most key files make, which stays below q_h/2^k where the bound has
#      eta q_h/2^k; files submitted to a key file that does not make their salt, one of them of format 1.0.0,
#      built against the attacker's evaluations, whose exact probability of acceptance stays below
#      (c + w + 2 + 2m')/2^k; a search for the key of a block at the nonce that the most files have, which
#      gains the factor delta of the bound; and two files of one key file with one salt, one nonce and one
#      message, which are one file and reach the term q(q-1)/(2(2^s-1)(2^v-1)).
#   6. Files of format 1.0.0 made (section 3.3, step 4b). Their tweaks are values of R under the tweak key
#      at messages that do not hold the salt, in every world. World 4a with pi drawn value by value runs
#      alike with world 4 unless an event of step 4b happens, for an attacker that makes such files,
#      guesses tweak keys at the messages of the blocks, and calls pi at the states that its values of R
#      give with the nonces of the files. The frequency of each event is set beside its count, in which a
#      call of pi counts 1 + w for a block, w being the keys at which the attacker's evaluations give
#      the key of the call. An attacker that puts the values of a few guesses to pi with the nonce of
#      every file gains the factor 2 over one that calls pi under keys of its own.
#   7. Format 1.3.0 (sections 3.4 and 7.7). The keys that fit a block: with random functions from keys of
#      k bits to blocks of 2k bits, the ratio of three keys of 256 bits to a block of 512, one stream leaves
#      a wrong block a fitting key with 2^-k, two streams leave about one pair for every value, which a
#      meet-in-the-middle finds, and three streams about 2^k triples, the count over all of them showing
#      about sqrt(2/pi)/2 2^(-k/2) per block. Step 4b of section 3.4: a block is the XOR of the block
#      function at three states, each with a key of its own and a nonce of its own, and world 4a with pi
#      drawn value by value runs alike with world 4 unless the attacker reaches the three states of a block
#      (it calls pi at each of them, or at two of them and the inverse of pi at the value that gives the
#      block at the third), two streams of blocks have one state, or the inverse of pi answers with the state
#      of a block. Without the event of the three states the list leaves runs unexplained, and the inverse
#      reaches the last state of a block in runs that differ for no other reason. An attacker that calls pi
#      at every key of the three streams of a block has that event in every run, and gains no more than the
#      count over the triples.
#   8. Format 1.4.0 (sections 3.5 and 7.8). Step 4b of section 3.5: the world of part 7 with one triple of keys
#      for every segment of 2 or 4 blocks, files of up to 4 blocks, and the same attacker; the lists of events
#      of part 7 stay complete. Two blocks of a segment: with random functions from keys of k bits to blocks of
#      2k bits at two counters, a meet-in-the-middle over the keys of the three streams finds the true triple
#      among about 1 + 2^-k that fit both blocks, where two uniform blocks have 2^-k on average.
#
# Parts 1 to 3 show that the lists of events are complete at these sizes; what the events cost is the
# count of the derivation, which they set beside their frequencies for this attacker; parts 6 and 7 do
# the same for files of format 1.0.0 and of format 1.3.0, and part 8 for format 1.4.0. Parts 5 to 8 show what
# their attacks reach, not that no attack reaches more. The script needs Python 3 and nothing else, takes no argument and about
# 20 seconds, and exits with 1 if a check fails. The runs have fixed seeds.
#
#   tools/toy_format.py

import hashlib
import math
import random
import sys
from collections import Counter, defaultdict
from math import factorial

failed = False
F12, F10 = "1.2.0", "1.0.0"
LABELS = ("tweak", "mac", "pad")  # the messages of a format and a salt under K: 38 or 40 bytes in the format
EXPA = 0x61707865  # the first word of the constants of ChaCha20, "expa"


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def H(*parts):
    """A uniform 64-bit value for every list of arguments: the randomness of a run, value by value."""
    return int.from_bytes(hashlib.blake2b(repr(parts).encode(), digest_size=8).digest(), "big")


def eta(q, u, n):
    """The sum of section 3.3 for q draws, at most u of them counted, among n values: eta for the salts,
    and with the factor of the counter delta for the nonces."""
    return sum(min(1.0, q**t / (factorial(t) * n ** (t - 1))) for t in range(1, u + 1))


class World:
    """One run of the format. The kind says which world:
         real    world 0: R and pi, and unseal answers at once
         defer   world 0 with the check of every file submitted made at the end of the run
         prog    defer, with R programmed from the first file of an instance (j, s): rho_j at the messages
                 of format 1.2.0 with s under K_j, mu_(j,s) at the bodies of format 1.2.0 with s under the
                 MAC key of the instance; a point that the attacker evaluated before keeps its value
         w3      world 3 of section 3.3: rho_j and mu_(j,s) for the format, R for the attacker
         w3salt  world 3 with one function for every salt, that of the first key file that makes it
         prog4a  world 3 with R programmed from the first file of an instance at its tweaks, to theta_(j,s)
         w4a     world 4a: theta_(j,s) for the tweaks of the format, R for the attacker
         w4file  world 4a with one function for every file: theta_(j,s) for the first file of an instance,
                 and a function of its own for every other file
         w4lazy  world 4a with pi drawn value by value, coupled with world 4
         w4      world 4, the ideal world: blocks and tags uniform, and pi for the attacker from a
                 permutation that the files do not touch"""

    def __init__(self, kind, seed, k, a, c, v, s, u):
        self.kind, self.seed, self.u = kind, seed, u
        self.k, self.a, self.c, self.v, self.h = k, a, c, v, k // 2
        self.vk, self.vc, self.vv, self.vs = 1 << k, 1 << c, 1 << v, 1 << s
        self.vb = 1 << (a + self.h)  # a block: the field of the constants and the first half of the key
        self.rest = 1 << (self.h + c + v)  # the rest of the state: the second half of the key, counter, nonce
        self.bits = a + k + c + v
        self.const = EXPA >> (32 - a)
        self.K = [H(seed, "K", j) % self.vk for j in range(u)]
        self.made = []  # a dict for every file made
        self.makers = defaultdict(list)  # salt -> the key files that make it, in the order of their first file
        self.born = {}  # (j, s) -> the place in the trace of the first file of the instance
        self.submitted = []  # (j, body, tag)
        self.trace = []  # what the attacker sees
        self.a_R, self.a_pi = [], []  # the attacker's evaluations, with their place in the trace
        self.seen = {}  # worlds prog and prog4a: the points that the attacker evaluated, with their values
        self.prog_key, self.prog_mac, self.prog_tw = {}, {}, {}
        self.fwd, self.bwd = {}, {}  # pi as drawn so far; in world 4 the attacker's permutation only
        self.mu_lazy = {}

    # The state of the block function and the block that it gives.
    def state(self, key, ctr, nonce):
        return (((self.const << self.k | key) << self.c | ctr) << self.v) | nonce

    def head(self, x):
        """The first a + k/2 bits of a state: the field of the constants and the first half of the key."""
        return x // self.rest

    def add(self, p, q, sign=1):
        """Two values of a + k/2 bits, added (or subtracted) field by field: a field of a bits and one of
        k/2 bits."""
        hi = ((p >> self.h) + sign * (q >> self.h)) % (1 << self.a)
        return hi << self.h | (p + sign * q) % (1 << self.h)

    def zof(self, x, y):
        """The block that the block function gives at the state x when pi(x) = y."""
        return self.add(self.head(y), self.head(x))

    def yof(self, x, z, rest):
        """The value y of pi at x for which the block function gives z, with the rest of y."""
        return self.add(z, self.head(x), -1) * self.rest + rest

    def pi(self, forward, x, name="pi"):
        """pi (forward) or its inverse at x, drawn value by value."""
        table, back = (self.fwd, self.bwd) if forward else (self.bwd, self.fwd)
        if x not in table:
            val, attempt = H(self.seed, name, forward, x) % (1 << self.bits), 0
            while val in back:
                attempt += 1
                val = H(self.seed, name, forward, x, attempt) % (1 << self.bits)
            table[x], back[val] = val, x
        return table[x]

    def keystream(self, T, l, nonce, i):
        """The block of block l of file i under the key T, with the state x and the value y of pi at it."""
        x = self.state(T, l % self.vc, nonce)
        if self.kind in ("w4", "w4lazy"):
            y = self.yof(x, H(self.seed, "z", i, l) % self.vb, H(self.seed, "rest", i, l) % self.rest)
            if self.kind == "w4lazy":  # pi at x: its value if it has one, else this y if it is free
                if x in self.fwd:
                    y = self.fwd[x]
                else:
                    attempt = 0
                    while y in self.bwd:
                        attempt += 1
                        y = H(self.seed, "y", i, l, attempt) % (1 << self.bits)
                    self.fwd[x], self.bwd[y] = y, x
        else:
            y = self.pi(True, x)
        return self.zof(x, y), x, y

    # The randomness: R, rho_j, mu_(j,s) and theta_(j,s) as functions of the seed.
    def Rb(self, key, msg):
        return H(self.seed, "R", key, msg) % self.vk

    def rho(self, j, msg):
        return H(self.seed, "rho", j, msg) % self.vk

    def mu(self, j, s, body):
        return H(self.seed, "mu", j, s, body) % self.vk

    def theta(self, j, s, l):
        return H(self.seed, "theta", j, s, l) % self.vk

    def Rp(self, key, msg):
        """R of the worlds prog and prog4a: programmed at the points of the instances, except where the
        attacker evaluated it before."""
        if (key, msg) in self.seen:
            return self.seen[(key, msg)]
        if self.kind == "prog" and msg[1] == F12:
            if msg[0] == "key" and (key, msg) in self.prog_key:
                return self.prog_key[(key, msg)]
            if msg[0] == "body" and (key, msg[2]) in self.prog_mac:
                return self.mu(self.prog_mac[(key, msg[2])], msg[2], msg)
        if self.kind == "prog4a" and msg[0] == "block" and msg[1] == F12 and (key, msg[2]) in self.prog_tw:
            return self.theta(self.prog_tw[(key, msg[2])], msg[2], msg[3])
        return self.Rb(key, msg)

    # The format. Messages: ("key", format, label, salt), ("block", "1.2.0", salt, number),
    # ("block", "1.0.0", number) and ("body", format, salt, nonce, blocks).
    def seal10(self, j, message):
        """A file of format 1.0.0, in the worlds real, w4lazy and w4. Its keys are those of its salt in
        format 1.0.0, R under K_j in the real world and rho_j in the others; its tweaks are R under its
        tweak key at the messages of its blocks, which do not hold the salt, in every world."""
        i = len(self.made)
        s = 1 + H(self.seed, "salt", i) % (self.vs - 1)
        nonce = 1 + H(self.seed, "nonce", i) % (self.vv - 1)
        key = self.Rb if self.kind == "real" else self.rho
        tk, mk = (key(self.K[j] if self.kind == "real" else j, ("key", F10, lab, s)) for lab in LABELS[:2])
        blocks, io, keys = [], [], []
        for l, m in enumerate(message):
            T = self.Rb(tk, ("block", F10, l))
            z, x, y = self.keystream(T, l, nonce, i)
            blocks.append(m ^ z)
            io.append((x, y))
            keys.append(T)
        body = ("body", F10, s, nonce, tuple(blocks))
        if self.kind == "real":
            tag = self.Rb(mk, body)
        elif self.kind == "w4lazy":
            tag = self.mu_lazy.setdefault((j, F10, s, body), H(self.seed, "tag", i) % self.vk)
        else:
            tag = H(self.seed, "tag", i) % self.vk
        self.made.append({"i": i, "j": j, "s": (F10, s), "nonce": nonce, "body": body, "tag": tag, "io": io,
                          "keys": keys, "tk": tk})
        self.trace.append(("seal", j, body, tag))
        return body, tag

    def seal(self, j, message, fmt=F12):
        if fmt == F10:
            return self.seal10(j, message)
        i = len(self.made)
        s = 1 + H(self.seed, "salt", i) % (self.vs - 1)
        nonce = 1 + H(self.seed, "nonce", i) % (self.vv - 1)
        first = j not in self.makers[s]
        if first:
            self.makers[s].append(j)
            self.born[(j, s)] = len(self.trace)
            if self.kind == "prog":  # program the points of the instance, unless another key file did
                for lab in LABELS:
                    self.prog_key.setdefault((self.K[j], ("key", F12, lab, s)), self.rho(j, ("key", F12, lab, s)))
                self.prog_mac.setdefault((self.Rp(self.K[j], ("key", F12, "mac", s)), s), j)
            elif self.kind == "prog4a":
                self.prog_tw.setdefault((self.rho(j, ("key", F12, "tweak", s)), s), j)
        if self.kind in ("real", "defer"):
            tk, mk = (self.Rb(self.K[j], ("key", F12, lab, s)) for lab in LABELS[:2])
        elif self.kind == "prog":
            tk, mk = (self.Rp(self.K[j], ("key", F12, lab, s)) for lab in LABELS[:2])
        else:
            tk, mk = (self.rho(j, ("key", F12, lab, s)) for lab in LABELS[:2])
        blocks, io, keys = [], [], []
        for l, m in enumerate(message):
            if self.kind in ("w4a", "w4lazy", "w4"):
                T = self.theta(j, s, l)
            elif self.kind == "w4file":  # one function for every file: that of the instance for its first
                T = self.theta(j, s, l) if first else H(self.seed, "theta-file", i, l) % self.vk
            elif self.kind == "prog4a":
                T = self.Rp(tk, ("block", F12, s, l))
            else:
                T = self.Rb(tk, ("block", F12, s, l))
            z, x, y = self.keystream(T, l, nonce, i)
            blocks.append(m ^ z)
            io.append((x, y))
            keys.append(T)
        body = ("body", F12, s, nonce, tuple(blocks))
        if self.kind in ("real", "defer"):
            tag = self.Rb(mk, body)
        elif self.kind == "prog":
            tag = self.Rp(mk, body)
        elif self.kind == "w3salt":
            tag = self.mu(self.makers[s][0], s, body)
        elif self.kind == "w4lazy":
            tag = self.mu_lazy.setdefault((j, s, body), H(self.seed, "tag", i) % self.vk)
        elif self.kind == "w4":
            tag = H(self.seed, "tag", i) % self.vk
        else:
            tag = self.mu(j, s, body)
        self.made.append({"i": i, "j": j, "s": s, "nonce": nonce, "body": body, "tag": tag, "io": io,
                          "keys": keys})
        self.trace.append(("seal", j, body, tag))
        return body, tag

    def decrypt(self, j, body):
        f, s, nonce, blocks = body[1:]
        tk = self.Rb(self.K[j], ("key", f, "tweak", s))
        message = []
        for l, block in enumerate(blocks):
            T = self.Rb(tk, ("block", F12, s, l) if f == F12 else ("block", F10, l))
            message.append(block ^ self.keystream(T, l, nonce, None)[0])
        return tuple(message)

    def unseal(self, j, body, tag):
        self.submitted.append((j, body, tag))
        answer = "error"
        if self.kind == "real" and self.Rb(self.Rb(self.K[j], ("key", body[1], "mac", body[2])), body) == tag:
            answer = ("message", self.decrypt(j, body))
        self.trace.append(("unseal", j, body, tag, answer))
        return answer

    def mu3(self, j, s, body):
        return self.mu(self.makers[s][0] if self.kind == "w3salt" else j, s, body)

    def checks(self):
        """The check of every file submitted, made at the end of the run."""
        out = []
        for j, body, tag in self.submitted:
            f, s = body[1], body[2]
            mac = ("key", f, "mac", s)
            if self.kind in ("real", "defer"):
                out.append(self.Rb(self.Rb(self.K[j], mac), body) == tag)
            elif self.kind == "prog":
                out.append(self.Rp(self.Rp(self.K[j], mac), body) == tag)
            elif self.kind in ("w4lazy", "w4"):
                out.append(False)
            elif f == F12 and j in self.makers[s]:  # world 3: the instance makes the salt, before or after
                out.append(self.mu3(j, s, body) == tag)
            else:  # with R, where the MAC key of a key file that makes s stands for the function of its instance
                mk = self.Rb(self.K[j], mac)
                owner = next((jj for jj in self.makers[s] if self.rho(jj, mac) == mk), None) if f == F12 else None
                out.append((self.mu3(owner, s, body) if owner is not None else self.Rb(mk, body)) == tag)
        return out

    # The attacker's evaluations.
    def eval_R(self, key, msg):
        if self.kind in ("prog", "prog4a"):
            val = self.seen.setdefault((key, msg), self.Rp(key, msg))
        else:
            val = self.Rb(key, msg)
        self.a_R.append((key, msg, val, len(self.trace)))
        self.trace.append(("R", key, msg, val))
        return val

    def eval_pi(self, forward, x):
        val = self.pi(forward, x, "pa" if self.kind in ("w4lazy", "w4") else "pi")
        self.a_pi.append((forward, x, val))
        self.trace.append(("pi", forward, x, val))
        return val


def attack(w, seed, steps):
    """The attacker of parts 1 to 4: its choices depend on its seed and on what it has seen."""
    rng = random.Random(H(seed, "attacker"))
    files, got, keys, derived = [], [], [], defaultdict(dict)

    def salt():
        return 1 + rng.randrange(w.vs - 1)

    def nonce():
        return 1 + rng.randrange(w.vv - 1)

    def tweak_message():
        return ("block", F12, salt(), rng.randrange(3)) if rng.random() < 0.7 else ("block", F10, rng.randrange(3))

    for _ in range(steps):
        r = rng.random()
        if r < 0.26 or not files:
            j = rng.randrange(w.u)
            message = [rng.randrange(w.vb) for _ in range(rng.randint(1, 3))]
            body, tag = w.seal(j, message)
            files.append((j, body, tag, message))
        elif r < 0.46:
            way = rng.randrange(5)
            j0, body, tag, _ = files[rng.randrange(len(files))]
            if way == 0 and w.u > 1:  # a file of another key file
                j = rng.choice([x for x in range(w.u) if x != j0])
            elif way == 1:  # an altered file to the key file that made it
                j, tag = j0, tag ^ 1
            else:
                j = rng.randrange(w.u)
                full = [(g, f, s, d) for (g, f, s), d in sorted(derived.items()) if "tweak" in d and "mac" in d]
                if way >= 3 and full:  # a file built from keys derived from a guess, in their format
                    g, f, s, d = full[rng.randrange(len(full))]
                    nc, blocks = nonce(), []
                    for l in range(rng.randint(1, 2)):
                        T = w.eval_R(d["tweak"], ("block", F12, s, l) if f == F12 else ("block", F10, l))
                        x = w.state(T, l % w.vc, nc)
                        blocks.append(rng.randrange(w.vb) ^ w.zof(x, w.eval_pi(True, x)))
                    body = ("body", f, s, nc, tuple(blocks))
                    tag = w.eval_R(d["mac"], body)
                else:  # a fresh body of either format with any salt
                    body = ("body", rng.choice((F12, F10)), salt(), nonce(),
                            tuple(rng.randrange(w.vb) for _ in range(rng.randint(1, 2))))
                    tag = rng.randrange(w.vk)
            if not any((j, body, tag) == (x[0], x[1], x[2]) for x in files):
                w.unseal(j, body, tag)
        elif r < 0.80:
            way = rng.randrange(4)
            if way == 0:  # a guess of the key of a key file at a message of a format and a salt, or more of one
                if derived and rng.random() < 0.5:
                    g, f, s = rng.choice(sorted(derived))
                else:
                    g, f, s = rng.randrange(w.vk), rng.choice((F12, F12, F10)), salt()
                lab = rng.choice(LABELS)
                derived[(g, f, s)][lab] = w.eval_R(g, ("key", f, lab, s))
                got.append(derived[(g, f, s)][lab])
            elif way == 1:  # a guess of a MAC key, at a body made
                w.eval_R(rng.randrange(w.vk), files[rng.randrange(len(files))][1])
            elif way == 2 and got:  # under a value got before: a body, a message of a tweak or of a key
                key, pick = rng.choice(got), rng.randrange(3)
                msg = (files[rng.randrange(len(files))][1] if pick == 0 else tweak_message() if pick == 1
                       else ("key", rng.choice((F12, F10)), rng.choice(LABELS), salt()))
                val = w.eval_R(key, msg)
                got.append(val)
                if pick == 1:
                    keys.append(val)
            else:  # a guess of a tweak key at a message of a tweak
                val = w.eval_R(rng.randrange(w.vk), tweak_message())
                got.append(val)
                keys.append(val)
        else:
            _, body, _, message = files[rng.randrange(len(files))]
            nc = body[3] if rng.random() < 0.7 else nonce()
            if rng.random() < 0.6:  # pi at a state with a key that it computed or guessed
                key = rng.choice(keys) if keys and rng.random() < 0.5 else rng.randrange(w.vk)
                w.eval_pi(True, w.state(key, rng.randrange(w.vc), nc))
            else:  # its inverse at a value made from a block of a file, a guess of its key and of the rest
                l = rng.randrange(len(message))
                x = w.state(rng.randrange(w.vk), l % w.vc, nc)
                w.eval_pi(False, w.yof(x, body[4][l] ^ message[l], rng.randrange(w.rest)))
    return w


def events_13(w, after_only=False):
    """The events of steps 1 to 3 in a run of world 3; with after_only, the evaluations made before the
    key file makes the salt are left out."""
    ev = set()
    for key, msg, _, at in w.a_R:
        if msg[1] != F12 or msg[0] not in ("key", "body"):
            continue
        s = msg[3] if msg[0] == "key" else msg[2]
        for j in w.makers.get(s, []):
            if after_only and at < w.born[(j, s)]:
                continue
            if msg[0] == "key" and key == w.K[j]:
                ev.add("key of a key file")
            if msg[0] == "body" and key == w.rho(j, ("key", F12, "mac", s)):
                ev.add("MAC key of an instance")
    if len(set(w.K)) < w.u:
        ev.add("two key files, one key")
    for s, js in w.makers.items():
        if len({w.rho(j, ("key", F12, "mac", s)) for j in js}) < len(js):
            ev.add("one MAC key for one salt")
    return ev


def other_pairs(w):
    """The pairs of files of two key files."""
    return sum(1 for a in range(len(w.made)) for b in range(a) if w.made[a]["j"] != w.made[b]["j"])


def counts_13(w):
    """The counts of the derivation for the events of steps 1 to 3 in a run of world 3, in the form that
    the derivation takes their expected value: the evaluations times the key files that make the salt,
    over 2^k, and so on. The bound puts eta, which bounds the expected largest number of these key files,
    in the place of that number."""
    c = Counter()
    for key, msg, _, _ in w.a_R:
        if msg[1] == F12 and msg[0] == "key":
            c["key of a key file"] += len(w.makers.get(msg[3], [])) / w.vk
        elif msg[1] == F12 and msg[0] == "body":
            c["MAC key of an instance"] += len(w.makers.get(msg[2], [])) / w.vk
    c["two key files, one key"] = w.u * (w.u - 1) / (2 * w.vk)
    c["one MAC key for one salt"] = other_pairs(w) / (w.vk * (w.vs - 1))
    for j, body, tag in w.submitted:
        f, s = body[1], body[2]
        if f == F12 and j in w.makers[s]:
            c["a file submitted passes"] += 1 / w.vk
        else:
            keys_tau = {key for key, msg, val, _ in w.a_R if msg == body and val == tag}
            cc = sum(1 for key, msg, val, _ in w.a_R if msg == ("key", f, "mac", s) and val in keys_tau)
            mm = len(w.makers[s]) if f == F12 else 0
            c["a file submitted passes"] += (cc + len(keys_tau) + 2 + 2 * mm) / w.vk
    return c


def events_4a(w):
    """The events of step 4a in a run of world 4a."""
    ev = set()
    for key, msg, _, _ in w.a_R:
        if msg[0] == "block" and msg[1] == F12 and any(
                w.rho(j, ("key", F12, "tweak", msg[2])) == key for j in w.makers.get(msg[2], [])):
            ev.add("tweak key of an instance")
    for s, js in w.makers.items():
        if len({w.rho(j, ("key", F12, "tweak", s)) for j in js}) < len(js):
            ev.add("one tweak key for one salt")
    return ev


def counts_4a(w):
    c = Counter()
    for key, msg, _, _ in w.a_R:
        if msg[0] == "block" and msg[1] == F12:
            c["tweak key of an instance"] += len(w.makers.get(msg[2], [])) / w.vk
    c["one tweak key for one salt"] = other_pairs(w) / (w.vk * (w.vs - 1))
    return c


def blocks_of(w):
    return [(f, l, x, y) for f in w.made for l, (x, y) in enumerate(f["io"])]


def events_4b(w):
    """The events of step 4b in a run of world 4, with the state and the value of pi that world 4a would
    give every block."""
    ev = set()
    bl = blocks_of(w)
    states = Counter(x for _, _, x, _ in bl)
    values, value_at = {y for _, _, _, y in bl}, {}
    if any(n > 1 for n in states.values()):
        ev.add("two blocks, one state")
    for _, _, x, y in bl:
        if value_at.setdefault(y, x) != x:
            ev.add("a value repeated")
    for forward, x, val in w.a_pi:
        if forward:
            if x in states:
                ev.add("pi at the state of a block")
            if val in values:
                ev.add("a value repeated")
        else:
            if x in values:
                ev.add("pi^-1 at the value of a block")
            if val in states:
                ev.add("a value repeated")
    return ev


def counts_4b(w):
    """The counts of the derivation for the events of step 4b in a run of world 4: a call of pi against
    the blocks at its counter and nonce, 2^-k each; a pair of blocks with one counter and nonce, 1 for two
    files of one instance at one number and 2^-k otherwise; a call of the inverse against every block,
    2^-(k + c + v) each, for the first half of the key and the rest of the value of pi that a block does
    not show; and 5 sigma (p + sigma) values of pi against the 2^(k/2 + k + c + v) states."""
    c = Counter()
    bl = blocks_of(w)
    at_input = Counter((l % w.vc, f["nonce"]) for f, l, _, _ in bl)
    for forward, x, _ in w.a_pi:
        if forward:
            c["pi at the state of a block"] += at_input[((x >> w.v) % w.vc, x % w.vv)] / w.vk
        else:
            c["pi^-1 at the value of a block"] += len(bl) / (w.vk * w.vc * w.vv)
    for a in range(len(bl)):
        for b in range(a):
            fa, la, _, _ = bl[a]
            fb, lb, _, _ = bl[b]
            if la % w.vc == lb % w.vc and fa["nonce"] == fb["nonce"]:
                one = (fa["j"], fa["s"], la) == (fb["j"], fb["s"], lb)
                c["two blocks, one state"] += 1 if one else 1 / w.vk
    c["a value repeated"] = 5 * len(bl) * (len(w.a_pi) + len(bl)) / (1 << w.bits)
    return c


def compare(kind_a, kind_b, seeds, sizes, steps, events, with_checks):
    """Runs the two worlds on the same seeds and returns, for every run, whether they differ, the events
    of the run of the second world, and the two runs."""
    out = []
    for seed in seeds:
        a = attack(World(kind_a, seed, *sizes), seed, steps)
        b = attack(World(kind_b, seed, *sizes), seed, steps)
        differ = a.trace != b.trace or (with_checks and a.checks() != b.checks())
        out.append((differ, events(b), b, a))
    return out


def shared(w):
    """Whether the run has two files of one key file with one salt, a salt that two key files make, a key
    file that makes the salt of a foreign file of format 1.2.0 submitted to it before, two files with one
    nonce, two files of one key file with one salt and one nonce, and a file whose counter wraps."""
    one = len({(f["j"], f["s"]) for f in w.made}) < len(w.made)
    two = any(len(js) > 1 for js in w.makers.values())
    later, made, foreign = False, defaultdict(set), defaultdict(set)
    for entry in w.trace:
        if entry[0] == "seal":
            j, s = entry[1], entry[2][2]
            later |= s in foreign[j] and s not in made[j]
            made[j].add(s)
        elif entry[0] == "unseal" and entry[2][1] == F12 and entry[2][2] not in made[entry[1]]:
            foreign[entry[1]].add(entry[2][2])
    nonce = len({f["nonce"] for f in w.made}) < len(w.made)
    instance = len({(f["j"], f["s"], f["nonce"]) for f in w.made}) < len(w.made)
    wraps = any(len(f["io"]) > w.vc for f in w.made)
    return one, two, later, nonce, instance, wraps


def frequencies(runs, counts, names):
    freq, count = Counter(), Counter()
    for _, ev, w, _ in runs:
        for e in ev:
            freq[e] += 1
        count.update(counts(w))
    for e in names:
        f, c = freq[e] / len(runs), count[e] / len(runs)
        sd = math.sqrt(max(f, 1 / len(runs)) * (1 - f) / len(runs))
        check(f <= c + 5 * sd, f"{e}: in {f:.4f} of the runs, count of the derivation {c:.4f}")


SIZES = (8, 4, 1, 2, 2, 4)  # k, a, c, v, s, u: keys of 8 bits, constants of 4, a counter of one bit, three
# nonces, three salts, four key files
STEPS, RUNS = 40, 1500
seeds = range(RUNS)

print(f"1. Steps 1 to 3 of section 3.3: k = {SIZES[0]}, a = {SIZES[1]}, a counter of {SIZES[2]} bit, "
      f"{2**SIZES[3] - 1} nonces, {2**SIZES[4] - 1} salts, {SIZES[5]} key files, {STEPS} queries and evaluations "
      f"a run, {RUNS} runs")
deferred = compare("real", "defer", seeds, SIZES, STEPS, lambda w: set(), False)
bad = accepted_runs = 0
for differ, _, d, a in deferred:
    first = next((x for x, e in enumerate(a.trace) if e[0] == "unseal" and e[4] != "error"), None)
    if first is None:
        bad += differ or any(d.checks())
    else:
        accepted_runs += 1
        n = sum(1 for e in a.trace[:first] if e[0] == "unseal")
        bad += not (a.trace[:first] == d.trace[:first] and d.trace[first][4] == "error" and d.checks()[n]
                    and not any(d.checks()[:n]))
check(bad == 0, f"world 0 and world 0 with the checks at the end are alike until a file passes its check, in "
                f"{accepted_runs} runs with such a file, and alike in all answers in the other {RUNS - accepted_runs}")
runs13 = compare("prog", "w3", seeds, SIZES, STEPS, events_13, True)
sh = [shared(w) for _, _, w, _ in runs13]
print(f"        runs with two files of one key file with one salt: {sum(x[0] for x in sh)}; with a salt of two key "
      f"files: {sum(x[1] for x in sh)}; with a key file that makes the salt of a foreign file submitted to it "
      f"before: {sum(x[2] for x in sh)}")
unexplained = sum(1 for differ, ev, _, _ in runs13 if differ and not ev)
check(unexplained == 0, f"world 0 with R programmed and world 3 differ in {sum(r[0] for r in runs13)} runs, all of them "
                        f"with an event of the list; {sum(1 for r in runs13 if not r[1])} runs without an event, "
                        f"alike in all answers and checks")
freq_runs = [(d, ev | ({"a file submitted passes"} if any(w.checks()) else set()), w, a) for d, ev, w, a in runs13]
frequencies(freq_runs, counts_13, ("key of a key file", "MAC key of an instance", "two key files, one key",
                                   "one MAC key for one salt", "a file submitted passes"))

print("2. Step 4a: the same sizes and attacker")
runs4a = compare("prog4a", "w4a", seeds, SIZES, STEPS, events_4a, True)
unexplained = sum(1 for differ, ev, _, _ in runs4a if differ and not ev)
check(unexplained == 0, f"world 3 with R programmed at the tweaks and world 4a differ in {sum(r[0] for r in runs4a)} "
                        f"runs, all of them with an event of the list; {sum(1 for r in runs4a if not r[1])} runs "
                        f"without an event, alike in all answers and checks")
frequencies(runs4a, counts_4a, ("tweak key of an instance", "one tweak key for one salt"))

print("3. Step 4b: the same sizes and attacker")
runs4b = compare("w4lazy", "w4", seeds, SIZES, STEPS, events_4b, False)
sh = [shared(w) for _, _, w, _ in runs4b]
print(f"        runs with two files with one nonce: {sum(x[3] for x in sh)}; with two files of one key file with "
      f"one salt and one nonce: {sum(x[4] for x in sh)}; with a file whose counter wraps: {sum(x[5] for x in sh)}")
unexplained = sum(1 for differ, ev, _, _ in runs4b if differ and not ev)
check(unexplained == 0, f"world 4a with pi drawn value by value and world 4 differ in {sum(r[0] for r in runs4b)} "
                        f"runs, all of them with an event of the list; {sum(1 for r in runs4b if not r[1])} runs "
                        f"without an event, alike in all answers")
frequencies(runs4b, counts_4b, ("pi at the state of a block", "pi^-1 at the value of a block",
                                "two blocks, one state", "a value repeated"))

print("4. A wrong derivation is found")
wrong = compare("prog", "w3salt", seeds, SIZES, STEPS, events_13, True)
odd = [w for differ, ev, w, _ in wrong if differ and not ev]
check(odd and all(any(len(js) > 1 for js in w.makers.values()) for w in odd),
      f"a world 3 with one function for every salt, that of the first key file that makes it, differs from world 0 "
      f"in {len(odd)} runs without an event of the list, each of them with a salt that two key files make")
late = sum(1 for differ, _, w, _ in runs13 if differ and not events_13(w, after_only=True))
check(late > 0, f"an event list of steps 1 to 3 without the evaluations made before the key file makes the salt "
                f"leaves {late} runs that differ unexplained")
wrong4a = compare("prog4a", "w4file", seeds, SIZES, STEPS, events_4a, True)
odd = [w for differ, ev, w, _ in wrong4a if differ and not ev]
check(odd and all(shared(w)[0] for w in odd),
      f"a world 4a with one function for every file differs from world 3 in {len(odd)} runs without an event of "
      f"the list, each of them with two files of one key file with one salt")
n_wrong = sum(1 for differ, ev, _, _ in runs4b if differ and not (ev - {"two blocks, one state"}))
check(n_wrong > 0, f"step 4b without the event of two blocks with one state leaves {n_wrong} runs that differ "
                   f"unexplained")

print("5. Attacks, beside the terms of the bound at these sizes")


def search(seed, kind, k, a, c, v, s, u, budget):
    """Key files 0 .. u-1 make one file of one block each, the message 0. The attacker takes the salt that
    the most key files make, guesses keys 0, 1, 2, ... at its message of mac, checks each guess against
    the tag of every file with the salt, and confirms a tag that checks by decrypting the block."""
    w = World(kind, seed, k, a, c, v, s, u)
    group = defaultdict(list)
    for j in range(u):
        body, tag = w.seal(j, [0])
        group[body[2]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    files = group[salt]
    g = evals = 0
    while evals + 1 + len(files) <= budget:
        mk = w.eval_R(g, ("key", F12, "mac", salt))
        evals += 1
        for body, tag in files:
            evals += 1
            if w.eval_R(mk, body) == tag:
                tk = w.eval_R(g, ("key", F12, "tweak", salt))
                x = w.state(w.eval_R(tk, ("block", F12, salt, 0)), 0, body[3])
                if body[4][0] ^ w.zof(x, w.eval_pi(True, x)) == 0:
                    g += 1
                    return 1, len(files), g, len(w.a_R), len(w.a_pi), any(w.K[j] < g for j in w.makers[salt])
        g += 1
    return 0, len(files), g, len(w.a_R), len(w.a_pi), any(w.K[j] < g for j in w.makers[salt])


k, a, c, v, s, u, budget, trials = 12, 6, 1, 3, 3, 8, 512, 4000
ns = 2**s - 1
real = [search(seed, "real", k, a, c, v, s, u, budget) for seed in range(trials)]
ideal = [search(seed, "w4", k, a, c, v, s, u, budget) for seed in range(trials)]
p1, p0 = sum(r[0] for r in real) / trials, sum(r[0] for r in ideal) / trials
adv = p1 - p0
sd = math.sqrt((max(p1, 1 / trials) * (1 - p1) + max(p0, 1 / trials) * (1 - p0)) / trials)
qh = max(r[3] for r in real + ideal)
# G guesses fit the budget, J + 1 evaluations each, and one of the J keys is among them
expected = sum(1 - (1 - (budget // (1 + r[1])) / 2**k) ** r[1] for r in real) / trials
# in the ideal world, where the attacker's view does not depend on the keys, as in world 3 where the
# derivation counts the event
hit = sum(r[5] for r in ideal) / trials
counted = sum(r[2] * r[1] for r in ideal) / trials / 2**k  # guesses times the key files of the salt, over 2^k
vn = eta(u, u, ns)
spread = Counter(r[1] for r in real)
print(f"        {u} key files with a file each, {ns} salts; key files J at the salt of the most of them: "
      + ", ".join(f"{m} in {n} runs" for m, n in sorted(spread.items())))
check(adv < qh / 2**k - 3 * sd and abs(adv - expected) < 5 * sd and adv <= vn * qh / 2**k,
      f"key search at that salt, q_h at most {qh}: advantage {adv:.4f}, expected {expected:.4f} from "
      f"1 - (1 - G/2^k)^J with G = q_h/(J + 1) guesses; q_h/2^k = {qh / 2**k:.4f}, eta q_h/2^k = {vn * qh / 2**k:.4f} "
      f"(eta = {vn:.3f})")
check(hit <= counted + 5 * sd and hit > 0.8 * counted,
      f"in the ideal world its guesses meet the key of a key file of the salt in {hit:.4f} of the runs, where the "
      f"derivation counts {counted:.4f}, each guess against all J key files of the salt; a guess costs J + 1 "
      f"evaluations of R, so the advantage stays below q_h/2^k")


def foreign(seed, k, a, c, v, s, u, way):
    """Key files 1 .. u-1 make one file each; key file 0 makes none and gets a file with the salt that the
    most of them make. The attacker evaluates R at the body of the file under every key, and at the
    message of mac of its format and salt under half of the keys. way 0: a body of format 1.2.0 of its own,
    with the value that comes most often for the tag; way 1: the file of one of the key files of the salt;
    way 2: a body of format 1.0.0 of its own, as way 0. Returns the exact probability that key file 0
    accepts the file, over its key (uniform, not one of the other keys) and the values of R that nobody has
    evaluated, and the count (c + w + 2 + 2m')/2^k of the derivation."""
    w = World("real", seed, k, a, c, v, s, u)
    group = defaultdict(list)
    for j in range(1, u):
        body, tag = w.seal(j, [0])
        group[body[2]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    fmt = F10 if way == 2 else F12
    if way == 1:
        body, tag = group[salt][0]
        for key in range(w.vk):
            w.eval_R(key, body)
    else:
        body = ("body", fmt, salt, 1 + H(seed, "my nonce") % (w.vv - 1), (H(seed, "my block") % w.vb,))
        tag = Counter(w.eval_R(key, body) for key in range(w.vk)).most_common(1)[0][0]
    mac = ("key", fmt, "mac", salt)
    for key in range(w.vk // 2):
        w.eval_R(key, mac)
    known_x = {key: val for key, msg, val, _ in w.a_R if msg == body}  # R at x, as the attacker saw it
    for f in w.made:  # and as the format evaluated it: the tag of a file with this body
        if f["body"] == body:
            known_x.setdefault(w.Rb(w.K[f["j"]], ("key", F12, "mac", salt)), f["tag"])
    known_m = {key: val for key, msg, val, _ in w.a_R if msg == mac}
    keys_tau = {key for key, val in known_x.items() if val == tag}
    fresh_mk = (len(keys_tau) + (w.vk - len(known_x)) / w.vk) / w.vk  # a MAC key that nobody evaluated
    total, n = 0.0, 0
    for key in range(w.vk):
        if key in w.K[1:]:
            continue
        n += 1
        if key in known_m:
            mk = known_m[key]
            total += (known_x[mk] == tag) if mk in known_x else 1 / w.vk
        else:
            total += fresh_mk
    a_tau = {key for key, msg, val, _ in w.a_R if msg == body and val == tag}
    cc = sum(1 for key, val in known_m.items() if val in a_tau)
    mm = len(w.makers[salt]) if fmt == F12 else 0
    return total / n, (cc + len(a_tau) + 2 + 2 * mm) / w.vk, cc, len(a_tau), mm


k, a, c, v, s, u, trials = 8, 4, 1, 2, 2, 7, 1500
for way, text in ((0, "a body of format 1.2.0 of its own, the tag that its evaluations give most often"),
                  (1, "the file of a key file that makes the salt"),
                  (2, "a body of format 1.0.0 of its own, as the first")):
    res = [foreign(seed, k, a, c, v, s, u, way) for seed in range(trials)]
    p, cnt = sum(r[0] for r in res) / trials, sum(r[1] for r in res) / trials
    check(p <= cnt, f"a file submitted to a key file that does not make its salt, {text}: accepted with probability "
                    f"{p:.5f}, count (c + w + 2 + 2m')/2^k {cnt:.5f} (c {sum(r[2] for r in res) / trials:.2f}, "
                    f"w {sum(r[3] for r in res) / trials:.2f}, m' {sum(r[4] for r in res) / trials:.2f} on average)")


def shared_nonce(seed, kind, k, a, c, v, s, u, budget):
    """Key files 0 .. u-1 make one file of one block each, the message 0. The attacker takes the nonce of
    the most files and calls pi at the state of block 0 with that nonce under the guesses 0, 1, 2, ... of a
    key; it answers 1 if the block function gives the block of one of those files. Returns the answer, the
    number of files at the nonce, and whether a guess is the key of one of their blocks."""
    w = World(kind, seed, k, a, c, v, s, u)
    group = defaultdict(list)
    for j in range(u):
        w.seal(j, [0])
    for f in w.made:
        group[f["nonce"]].append(f)
    nc = max(sorted(group), key=lambda x: len(group[x]))
    blocks = {f["body"][4][0] for f in group[nc]}
    met = any(f["keys"][0] < budget for f in group[nc])
    for g in range(budget):
        x = w.state(g, 0, nc)
        if w.zof(x, w.eval_pi(True, x)) in blocks:
            return 1, len(group[nc]), met
    return 0, len(group[nc]), met


k, a, c, v, s, u, budget, trials = 12, 12, 1, 3, 3, 8, 256, 3000  # blocks of 18 bits: a guess that gives one is the key
nv = 2**v - 1
real = [shared_nonce(seed, "real", k, a, c, v, s, u, budget) for seed in range(trials)]
ideal = [shared_nonce(seed, "w4", k, a, c, v, s, u, budget) for seed in range(trials)]
p1, p0 = sum(r[0] for r in real) / trials, sum(r[0] for r in ideal) / trials
adv, met = p1 - p0, sum(r[2] for r in real) / trials
sd = math.sqrt((max(p1, 1 / trials) * (1 - p1) + max(p0, 1 / trials) * (1 - p0)) / trials)
expected = sum(1 - (1 - budget / 2**k) ** r[1] for r in real) / trials
dl = eta(u, u, nv)  # delta for files of one block
spread = Counter(r[1] for r in real)
print(f"        {u} files of one block, {nv} nonces; files L at the nonce of the most files: "
      + ", ".join(f"{m} in {n} runs" for m, n in sorted(spread.items())))
check(abs(met - expected) < 5 * sd and met > budget / 2**k + 5 * sd and met <= dl * budget / 2**k,
      f"a search for the key of a block at that nonce, p = {budget} calls of pi: its guesses meet the key of a "
      f"block in {met:.4f} of the runs, expected {expected:.4f} from 1 - (1 - p/2^k)^L, where one block gives "
      f"p/2^k = {budget / 2**k:.4f} and the bound counts delta p/2^k = {dl * budget / 2**k:.4f} (delta = {dl:.3f})")
check(adv > budget / 2**k + 3 * sd and adv <= dl * budget / 2**k,
      f"its advantage {adv:.4f}, above the {budget / 2**k:.4f} of a search against one block: the factor delta is "
      f"gained by an attack")


def same_header(seed, kind, k, a, c, v, s, q):
    """One key file makes q files of one block, the message 0. The attacker answers 1 if two of them have
    one salt and one nonce, and the same block and tag."""
    w = World(kind, seed, k, a, c, v, s, 1)
    seen = set()
    for _ in range(q):
        body, tag = w.seal(0, [0])
        if (body, tag) in seen:
            return 1
        seen.add((body, tag))
    return 0


k, a, c, v, s, q, trials = 12, 6, 1, 2, 3, 4, 6000
ns, nv = 2**s - 1, 2**v - 1
real = sum(same_header(seed, "real", k, a, c, v, s, q) for seed in range(trials)) / trials
ideal = sum(same_header(seed, "w4", k, a, c, v, s, q) for seed in range(trials)) / trials
adv, term = real - ideal, q * (q - 1) / (2 * ns * nv)
exact = 1 - math.prod(1 - i / (ns * nv) for i in range(q))
sd = math.sqrt(exact * (1 - exact) / trials)
check(abs(adv - exact) < 5 * sd and adv <= term and adv > 0.8 * term,
      f"{q} files of one key file, one block and one message, {ns} salts and {nv} nonces: two of them with one salt "
      f"and one nonce are one file in the real world: advantage {adv:.4f} (expected {exact:.4f}), term "
      f"q(q-1)/(2(2^s-1)(2^v-1)) {term:.4f}")


def attack10(w, seed, steps):
    """The attacker of part 6: it makes files of format 1.0.0, guesses tweak keys at the messages of the
    blocks, and calls pi at the states that its values of R, or keys of its own, give with the nonces of
    the files, and the inverse of pi at values of its own."""
    rng = random.Random(H(seed, "attacker10"))
    files, vals = [], []
    for _ in range(steps):
        r = rng.random()
        if r < 0.3 or not files:
            body, _ = w.seal(rng.randrange(w.u), [rng.randrange(w.vb) for _ in range(rng.randint(1, 3))], F10)
            files.append(body)
        elif r < 0.6:
            l = rng.randrange(3)
            vals.append((w.eval_R(rng.randrange(w.vk), ("block", F10, l)), l))
        else:
            body = files[rng.randrange(len(files))]
            T, l = vals[rng.randrange(len(vals))] if vals and rng.random() < 0.7 else (rng.randrange(w.vk), rng.randrange(3))
            if rng.random() < 0.8:
                w.eval_pi(True, w.state(T, l % w.vc, body[3]))
            else:
                w.eval_pi(False, rng.randrange(1 << w.bits))
    return w


def counts_10(w):
    """The counts of step 4b for files of format 1.0.0 in a run of world 4: a call of pi against the blocks
    at its counter and nonce, (1 + w)/2^k each, w being the keys at which the attacker evaluates R at the
    message of the block with the key of the call as the value; a pair of blocks with one counter and nonce,
    1 for two files of one instance at one number and otherwise 2/2^k, for one tweak key and for one value
    of R; a call of the inverse against every block, (2^-(k/2) + q_b/2^k) 2^-(k/2 + c + v), q_b being the
    evaluations of R at the messages of blocks; and the values of pi as in step 4b."""
    c = Counter()
    bl = blocks_of(w)
    gives = Counter((msg[2], val) for _, msg, val, _ in w.a_R if msg[0] == "block" and msg[1] == F10)
    qb = sum(gives.values())
    for forward, x, _ in w.a_pi:
        if forward:
            key, ctr, nonce = (x >> (w.c + w.v)) % w.vk, (x >> w.v) % w.vc, x % w.vv
            for f, l, _, _ in bl:
                if l % w.vc == ctr and f["nonce"] == nonce:
                    c["pi at the state of a block"] += (1 + gives[(l, key)]) / w.vk
        else:
            c["pi^-1 at the value of a block"] += len(bl) * (1 / (1 << w.h) + qb / w.vk) / ((1 << w.h) * w.vc * w.vv)
    for a in range(len(bl)):
        for b in range(a):
            fa, la, _, _ = bl[a]
            fb, lb, _, _ = bl[b]
            if la % w.vc == lb % w.vc and fa["nonce"] == fb["nonce"]:
                one = (fa["j"], fa["s"], la) == (fb["j"], fb["s"], lb)
                c["two blocks, one state"] += 1 if one else 2 / w.vk
    c["a value repeated"] = 5 * len(bl) * (len(w.a_pi) + len(bl)) / (1 << w.bits)
    return c


print("6. Files of format 1.0.0 made, step 4b: the sizes of part 1")
runs10 = []
for seed in seeds:
    wa, wb = attack10(World("w4lazy", seed, *SIZES), seed, STEPS), attack10(World("w4", seed, *SIZES), seed, STEPS)
    runs10.append((wa.trace != wb.trace, events_4b(wb), wb, wa))
unexplained = sum(1 for differ, ev, _, _ in runs10 if differ and not ev)
check(unexplained == 0, f"world 4a with pi drawn value by value and world 4 differ in {sum(r[0] for r in runs10)} "
                        f"runs, all of them with an event of the list; {sum(1 for r in runs10 if not r[1])} runs "
                        f"without an event, alike in all answers")
frequencies(runs10, counts_10, ("pi at the state of a block", "pi^-1 at the value of a block",
                                "two blocks, one state", "a value repeated"))


def reuse(seed, kind, k, a, c, v, s, q, g, with_R):
    """One key file makes q files of one block of format 1.0.0, the message 0. With R, the attacker
    evaluates R at the message of block 0 under the guesses 0 .. g-1 of a tweak key and calls pi, for every
    file and every guess, at the state that the value gives with the nonce of the file. Without R, it calls
    pi for every file at the keys 0 .. g-1. It answers 1 if the block function gives the block of the file.
    Returns the answer and the number of calls of pi."""
    w = World(kind, seed, k, a, c, v, s, 1)
    files = [w.seal(0, [0], F10)[0] for _ in range(q)]
    keys = sorted({w.eval_R(x, ("block", F10, 0)) for x in range(g)}) if with_R else list(range(g))
    answer = 0
    for body in files:
        for T in keys:
            x = w.state(T, 0, body[3])
            if w.zof(x, w.eval_pi(True, x)) == body[4][0]:
                answer = 1
    return answer, len(w.a_pi)


def lam(q, n):
    """The expected largest number of q uniform draws among n values that are equal, bounded as eta is."""
    return sum(min(1.0, q**t / (factorial(t) * n ** (t - 1))) for t in range(1, q + 1))


k, a, c, v, s, q, g, trials = 12, 12, 1, 8, 6, 8, 32, 2000  # blocks of 18 bits: a call that gives one has the key
res = {}
for with_R in (True, False):
    real = [reuse(seed, "real", k, a, c, v, s, q, g, with_R) for seed in range(trials)]
    ideal = [reuse(seed, "w4", k, a, c, v, s, q, g, with_R) for seed in range(trials)]
    p1, p0 = sum(r[0] for r in real) / trials, sum(r[0] for r in ideal) / trials
    res[with_R] = (p1 - p0, math.sqrt((max(p1, 1 / trials) * (1 - p1) + max(p0, 1 / trials) * (1 - p0)) / trials),
                   max(r[1] for r in real))
(adv_R, sd_R, p_R), (adv_0, sd_0, p_0) = res[True], res[False]
dl, om = eta(q, q, 2**v - 1), 1 + lam(g, 2**k)
check(abs(adv_0 - (1 - (1 - g / 2**k) ** q)) < 5 * sd_0 and adv_0 <= dl * p_0 / 2**k,
      f"{q} files of one block, keys of {k} bits; {g} keys of its own for every file, p = {p_0} calls of pi: "
      f"advantage {adv_0:.4f}, p/2^k = {p_0 / 2**k:.4f}")
check(adv_R > adv_0 + 3 * (sd_R + sd_0) and adv_R > 1.6 * adv_0 and adv_R <= om * dl * p_R / 2**k,
      f"the values of R under {g} guesses of a tweak key for every file, at most {p_R} calls of pi: advantage "
      f"{adv_R:.4f}, {adv_R / adv_0:.2f} times the other; the bound counts omega delta p/2^k = "
      f"{om * dl * p_R / 2**k:.4f} (omega = {om:.3f}, delta = {dl:.3f}): the factor 2 of omega is gained by an attack"
      f", with {g} evaluations of R")


print("7. Format 1.3.0: three streams")


def xor_counts(hists, size):
    """The number of ways to make every value as the XOR of one value of each histogram."""
    total = hists[0]
    for h in hists[1:]:
        new = [0] * size
        for y, ny in enumerate(h):
            if ny:
                for x, nx in enumerate(total):
                    if nx:
                        new[x ^ y] += nx * ny
        total = new
    return total


def spread(counts, keys):
    """The statistical distance between the value of a block under uniform keys and a uniform value."""
    size = len(counts)
    return sum(abs(n / keys - 1 / size) for n in counts) / 2


k, trials = 6, 8  # keys of 6 bits, blocks of 12: the ratio of 256 to 512
size, ideal_sd = 1 << (2 * k), math.sqrt(2 / math.pi) / 2 * 2 ** (-k / 2)
one, empty, fit, var, sds = [], [], [], [], []
for seed in range(trials):
    F = [[H(seed, "F", st, key) % size for key in range(1 << k)] for st in range(3)]
    hist = [[0] * size for _ in range(3)]
    for st in range(3):
        for y in F[st]:
            hist[st][y] += 1
    one.append(sum(1 for n in hist[0] if n) / size)
    pairs = xor_counts(hist[:2], size)
    empty.append(sum(1 for n in pairs if n == 0) / size)
    # the pairs that a meet-in-the-middle finds for a known block, on average over the pairs of keys
    fit.append(sum(n * n for n in pairs) / (1 << (2 * k)))
    triples = xor_counts(hist, size)
    mean = (1 << (3 * k)) / size
    var.append(sum((n - mean) ** 2 for n in triples) / size / mean)
    sds.append(spread(triples, 1 << (3 * k)))
    if min(triples) == 0:
        check(False, f"seed {seed}: a value with no triple")
check(max(one) <= 2**-k, f"one stream, keys of {k} bits on blocks of {2 * k}: a key fits at most {max(one):.5f} of the "
                         f"values, 2^-k = {2**-k:.5f}: a wrong guess of a block is refuted")
check(abs(sum(empty) / trials - 1 / math.e) < 0.02 and 1.9 < sum(fit) / trials < 2.1,
      f"two streams: no pair fits {sum(empty) / trials:.4f} of the values (1/e = {1 / math.e:.4f}); a meet-in-the-middle "
      f"on a known block finds {sum(fit) / trials:.2f} pairs on average, the right one among them")
check(0.85 < sum(var) / trials < 1.15 and abs(sum(sds) / trials - ideal_sd) < 0.1 * ideal_sd,
      f"three streams: every value has triples, 2^k = {1 << k} on average, with a variance of {sum(var) / trials:.3f} "
      f"times the mean; the count over all of them shows {sum(sds) / trials:.4f} per block, sqrt(2/pi)/2 2^(-k/2) = "
      f"{ideal_sd:.4f}")


class World130:
    """Step 4b of format 1.3.0 (section 3.4). A state of a + k + c + v bits; the block function adds the state
    to pi of it field by field, and a block is the XOR of the block function at the three states of the block,
    which have keys of their own and the nonces of the file, three that differ. The keys are uniform, as in
    world 4a: keys A and B of block l are the halves of theta at the instance (key file, salt, nonces), the
    word AB and l; key C is the half of theta at the instance, the word C and l // 2 that the parity of l
    chooses. The kind says which world:
         w4lazy  world 4a with pi drawn value by value, coupled with world 4: a block takes the value z of
                 world 4, and pi gets a value at a state of a block only when the attacker reaches it: the
                 value of world 4 while another state of the block has none, and for the last of the three
                 the value that gives z, which the inverse of pi answers with that state
         w4      world 4: blocks and tags uniform, and pi for the attacker from a permutation that the
                 files do not use"""

    def __init__(self, kind, seed, k, a, c, v, s, u):
        self.kind, self.seed, self.u = kind, seed, u
        self.k, self.a, self.c, self.v = k, a, c, v
        self.vk, self.vc, self.vv, self.vs = 1 << k, 1 << c, 1 << v, 1 << s
        self.bits = a + k + c + v
        self.vb = 1 << self.bits
        self.widths = (a, k, c, v)
        self.const = EXPA >> (32 - a)
        self.made, self.trace, self.a_pi = [], [], []
        self.fwd, self.bwd, self.mu_lazy = {}, {}, {}
        self.pending = defaultdict(list)  # a state of a block at which pi has no value yet -> the blocks
        self.open = {}  # a block -> its states without a value, and what their block functions must give

    def state(self, key, ctr, nonce):
        return (((self.const << self.k | key) << self.c | ctr) << self.v) | nonce

    def split(self, x):
        out = []
        for wd in reversed(self.widths):
            out.append(x % (1 << wd))
            x >>= wd
        return out[::-1]

    def join(self, f):
        x = 0
        for val, wd in zip(f, self.widths):
            x = x << wd | val
        return x

    def zof(self, x, y):
        return self.join([(p + q) % (1 << wd) for p, q, wd in zip(self.split(y), self.split(x), self.widths)])

    def yof(self, x, z):
        return self.join([(p - q) % (1 << wd) for p, q, wd in zip(self.split(z), self.split(x), self.widths)])

    def keys(self, inst, l):
        ab = H(self.seed, "theta130", inst, "AB", l) % (1 << 2 * self.k)
        cc = H(self.seed, "theta130", inst, "C", l // 2) % (1 << 2 * self.k)
        return ab >> self.k, ab % self.vk, cc >> self.k if l % 2 == 0 else cc % self.vk

    def draw(self, forward, x):
        """pi or its inverse at x as world 4 draws it for the attacker, value by value from the seed."""
        back = self.bwd if forward else self.fwd
        val, attempt = H(self.seed, "pa", forward, x) % self.vb, 0
        while val in back:
            attempt += 1
            val = H(self.seed, "pa", forward, x, attempt) % self.vb
        return val

    def seal(self, j, message):
        i = len(self.made)
        s = 1 + H(self.seed, "salt", i) % (self.vs - 1)
        nonces = tuple(random.Random(H(self.seed, "nonces", i)).sample(range(1, self.vv), 3))
        inst = (j, s) + nonces
        blocks, states, zs = [], [], []
        for l, m in enumerate(message):
            xs = [self.state(T, l % self.vc, nu) for T, nu in zip(self.keys(inst, l), nonces)]
            z = H(self.seed, "z", i, l) % self.vb
            if self.kind == "w4lazy":
                rest = z
                for x in xs:
                    if x in self.fwd:
                        rest ^= self.zof(x, self.fwd[x])
                free = [x for x in xs if x not in self.fwd]
                if free:
                    self.open[(i, l)] = [free, rest]
                    for x in free:
                        self.pending[x].append((i, l))
                else:  # pi has values at all three states: they give the block
                    z ^= rest
            blocks.append(m ^ z)
            states.append(xs)
            zs.append(H(self.seed, "z", i, l) % self.vb)
        body = (s, nonces, tuple(blocks))
        tag = H(self.seed, "tag", i) % self.vk
        if self.kind == "w4lazy":
            tag = self.mu_lazy.setdefault((j, s, body), tag)
        self.made.append({"i": i, "j": j, "inst": inst, "states": states, "zs": zs, "nonces": nonces})
        self.trace.append(("seal", j, body, tag))
        return body, tag

    def last(self, xs, z, values):
        """The state of a block at which values has no value while it has values at the other two, and the value
        that pi must have there for the block to be z."""
        free = [x for x in xs if x not in values]
        if len(free) != 1:
            return None
        rest = z
        for x in xs:
            if x in values:
                rest ^= self.zof(x, values[x])
        return free[0], self.yof(free[0], rest)

    def settle(self, x, val):
        """pi gets the value val at x, a state of blocks: what is left of each of them shrinks."""
        for b in self.pending.pop(x, []):
            free, rest = self.open[b]
            free.remove(x)
            self.open[b][1] = rest ^ self.zof(x, val)

    def eval_pi(self, forward, x):
        table = self.fwd if forward else self.bwd
        if x in table:
            val = table[x]
        else:
            val = self.draw(forward, x)
            if self.kind == "w4lazy":
                if forward and x in self.pending:
                    last = [b for b in self.pending[x] if len(self.open[b][0]) == 1]
                    if last:  # the last state of a block: its value is the one that gives z
                        val = self.yof(x, self.open[last[0]][1])
                        if val in self.bwd:
                            val = self.draw(True, x)
                    self.settle(x, val)
                elif not forward:
                    hit = next((b for b in self.open if len(self.open[b][0]) == 1
                                and self.yof(self.open[b][0][0], self.open[b][1]) == x), None)
                    if hit is not None:  # the value that gives a block at its last state: the inverse answers there
                        val = self.open[hit][0][0]
                    self.settle(val, x)
            if forward:
                self.fwd[x], self.bwd[val] = val, x
            else:
                self.bwd[x], self.fwd[val] = val, x
        self.a_pi.append((forward, x, val))
        self.trace.append(("pi", forward, x, val))
        return val


def attack130(w, seed, steps, longest=3):
    """The attacker of part 7: it makes files of up to longest blocks; calls pi at the three inputs of block 0
    of its first file with the keys in turn, and at the inputs of other blocks with keys of its own; and calls
    the inverse of pi at values of its own."""
    rng = random.Random(H(seed, "attacker130"))
    files, swept = [], [0, 0, 0]
    for _ in range(steps):
        r = rng.random()
        if r < 0.08 or not files:
            message = [rng.randrange(w.vb) for _ in range(rng.randint(1, longest))]
            files.append((w.seal(rng.randrange(w.u), message)[0], len(message)))
        elif r < 0.5:
            st = rng.randrange(3)
            w.eval_pi(True, w.state(swept[st] % w.vk, 0, files[0][0][1][st]))
            swept[st] += 1
        elif r < 0.85:
            body, n = files[rng.randrange(len(files))]
            w.eval_pi(True, w.state(rng.randrange(w.vk), rng.randrange(n) % w.vc, body[1][rng.randrange(3)]))
        else:
            w.eval_pi(False, rng.randrange(w.vb))
    return w


def streams_of(w):
    """Every stream of every block: (the file, the number of the block, the stream, its state)."""
    return [(f, l, st, x) for f in w.made for l, xs in enumerate(f["states"]) for st, x in enumerate(xs)]


def reach_130(w):
    """Whether the attacker reaches the three states of a block in a run of world 4: it calls pi at each of them,
    or at two of them and then the inverse of pi at the value that pi must have at the third for the block to
    be the one it got. The second of the two answers is whether the inverse reaches the last state."""
    called, made, inverse = {}, 0, False
    for e in w.trace:
        if e[0] == "seal":
            made += 1
        elif e[1]:
            called[e[2]] = e[3]
        elif any(w.last(xs, z, called) is not None and w.last(xs, z, called)[1] == e[2]
                 for f in w.made[:made] for xs, z in zip(f["states"], f["zs"])):
            inverse = True
    return inverse or any(all(x in called for x in xs) for f in w.made for xs in f["states"]), inverse


def events_130(w, without=()):
    """The events of step 4b of format 1.3.0 in a run of world 4, with the states that world 4a gives the blocks."""
    ev = set()
    answered = {val for forward, _, val in w.a_pi if not forward}
    if reach_130(w)[0]:
        ev.add("the three states of a block reached")
    st = Counter(x for _, _, _, x in streams_of(w))
    if any(n > 1 for n in st.values()):
        ev.add("two streams of blocks, one state")
    if any(x in answered for x in st):
        ev.add("pi^-1 answers with the state of a block")
    return ev - set(without)


def counts_130(w):
    """The counts of the derivation: for every block the product over its three states of the keys that the
    calls of pi try at its input, over 2^k, and for every call of the inverse the products over two of the
    states, over 2^k for the key of the third; a pair of streams at one input, 1 for one stream of one block of
    two files of one instance and 2^-k otherwise; and every answer of the inverse against the states of the
    blocks, among the states at which pi has no value."""
    c = Counter()
    tried = defaultdict(set)
    for forward, x, _ in w.a_pi:
        if forward:
            tried[x % (1 << (w.c + w.v))].add((x >> (w.c + w.v)) % w.vk)
    inverse = sum(1 for forward, _, _ in w.a_pi if not forward)
    for f in w.made:
        for xs in f["states"]:
            r = [len(tried[x % (1 << (w.c + w.v))]) / w.vk for x in xs]
            c["the three states of a block reached"] += (math.prod(r)
                                                        + inverse / w.vk * (r[0] * r[1] + r[0] * r[2] + r[1] * r[2]))
    ss = streams_of(w)
    for a in range(len(ss)):
        for b in range(a):
            fa, la, sa, xa = ss[a]
            fb, lb, sb, xb = ss[b]
            if xa % (1 << (w.c + w.v)) == xb % (1 << (w.c + w.v)):
                same = fa["inst"] == fb["inst"] and la == lb and sa == sb
                c["two streams of blocks, one state"] += 1 if same else 1 / w.vk
    c["pi^-1 answers with the state of a block"] = inverse * len(ss) / (w.vb - len(w.fwd))
    return c


SIZES7 = (4, 2, 2, 3, 2, 2)  # k, a, c, v, s, u: keys of 4 bits on a state of 11, a counter of 2 bits, seven nonces
STEPS7 = 80
print(f"        step 4b: k = {SIZES7[0]}, a state of {sum(SIZES7[:4])} bits, a counter of {SIZES7[2]} bits, "
      f"{2**SIZES7[3] - 1} nonces, three for every file, {2**SIZES7[4] - 1} salts, {SIZES7[5]} key files, "
      f"{STEPS7} queries and calls a run, {RUNS} runs")
runs130 = []
for seed in seeds:
    wa = attack130(World130("w4lazy", seed, *SIZES7), seed, STEPS7)
    wb = attack130(World130("w4", seed, *SIZES7), seed, STEPS7)
    runs130.append((wa.trace != wb.trace, events_130(wb), wb, wa))
unexplained = sum(1 for differ, ev, _, _ in runs130 if differ and not ev)
check(unexplained == 0, f"world 4a with pi drawn value by value and world 4 differ in {sum(r[0] for r in runs130)} runs, "
                        f"all of them with an event of the list; {sum(1 for r in runs130 if not r[1])} runs without an "
                        f"event, alike in all answers")
frequencies(runs130, counts_130, ("the three states of a block reached", "two streams of blocks, one state",
                                  "pi^-1 answers with the state of a block"))
one_state = sum(1 for _, _, w, _ in runs130 if any(x in {y for fw, y, _ in w.a_pi if fw} for f in w.made
                                                    for xs in f["states"] for x in xs))
n_wrong = sum(1 for differ, _, w, _ in runs130 if differ and not events_130(w, ("the three states of a block reached",)))
check(n_wrong > 0 and one_state > sum(r[0] for r in runs130),
      f"without the event of the three states reached the list leaves {n_wrong} runs that differ unexplained; calls "
      f"of pi meet a state of a block in {one_state} runs, more than differ")
n_inverse = sum(1 for _, _, w, _ in runs130 if reach_130(w)[1])
n_only = sum(1 for differ, ev, w, _ in runs130 if differ and ev == {"the three states of a block reached"}
             and not any(all(x in {y for fw, y, _ in w.a_pi if fw} for x in xs) for f in w.made for xs in f["states"]))
check(n_only > 0, f"the inverse of pi at the value that gives a block reaches the last of its states in {n_inverse} runs, "
                  f"and in {n_only} of them the worlds differ with no other event")


def all_keys(seed, k, a, c, v):
    """The attacker calls pi at every key of the three streams of block 0 of a file and counts the triples of
    keys that give each value of the block: the best test of a known block against a uniform one is the
    distance between the two, which it returns."""
    w = World130("w4", seed, k, a, c, v, 2, 1)
    nonces = tuple(random.Random(H(seed, "nonces", 0)).sample(range(1, w.vv), 3))
    hist = [[0] * w.vb for _ in range(3)]
    for st, nu in enumerate(nonces):
        for key in range(w.vk):
            x = w.state(key, 0, nu)
            hist[st][w.zof(x, w.eval_pi(True, x))] += 1
    return spread(xor_counts(hist, w.vb), 1 << (3 * k)), len(w.a_pi)


k, a, c, v = 6, 2, 1, 3  # keys of 6 bits, a state of 12
res = [all_keys(seed, k, a, c, v) for seed in range(trials)]
ideal_sd = math.sqrt(2 / math.pi) / 2 * 2 ** (-(3 * k - (a + k + c + v)) / 2)
check(abs(sum(r[0] for r in res) / trials - ideal_sd) < 0.1 * ideal_sd,
      f"pi at every key of the three streams of a block, {res[0][1]} calls, keys of {k} bits on a state of "
      f"{a + k + c + v}: the event of the three states in every run, and the count over the triples shows "
      f"{sum(r[0] for r in res) / trials:.4f}, sqrt(2/pi)/2 2^(-(3k - b)/2) = {ideal_sd:.4f}")

print("8. Format 1.4.0: three streams on a segment")


class World140(World130):
    """Step 4b of format 1.4.0 (section 3.5): World130 with the keys of segment l >> n for block l. Keys A and B
    of segment g are the halves of theta at the instance, the word AB and g; key C is the half of theta at the
    instance, the word C and g // 2 that the parity of g chooses. The states of the blocks of a segment differ in
    the counter, which has c bits, and a segment of 2^n blocks with n <= c never crosses its wrap."""

    def __init__(self, kind, seed, n, *sizes):
        super().__init__(kind, seed, *sizes)
        self.n = n

    def keys(self, inst, l):
        g = l >> self.n
        ab = H(self.seed, "theta140", inst, self.n, "AB", g) % (1 << 2 * self.k)
        cc = H(self.seed, "theta140", inst, self.n, "C", g // 2) % (1 << 2 * self.k)
        return ab >> self.k, ab % self.vk, cc >> self.k if g % 2 == 0 else cc % self.vk


for n in (1, 2):
    runs140 = []
    for seed in seeds:
        wa = attack130(World140("w4lazy", seed, n, *SIZES7), seed, STEPS7, 4)
        wb = attack130(World140("w4", seed, n, *SIZES7), seed, STEPS7, 4)
        runs140.append((wa.trace != wb.trace, events_130(wb), wb, wa))
    unexplained = sum(1 for differ, ev, _, _ in runs140 if differ and not ev)
    shared_keys = sum(1 for _, _, w, _ in runs140 if any(len(f["states"]) > 1 for f in w.made))
    print(f"        step 4b with segments of {2**n} blocks: the sizes and the attacker of part 7, files of up to "
          f"4 blocks, {RUNS} runs")
    check(unexplained == 0 and shared_keys > RUNS // 2,
          f"world 4a with pi drawn value by value and world 4 differ in {sum(r[0] for r in runs140)} runs, all of them "
          f"with an event of the list; {sum(1 for r in runs140 if not r[1])} runs without an event, alike in all "
          f"answers; {shared_keys} runs with a segment of more than one block")
    frequencies(runs140, counts_130, ("the three states of a block reached", "two streams of blocks, one state",
                                      "pi^-1 answers with the state of a block"))


def streams140(seed, k):
    """Random functions from keys of k bits to blocks of 2k bits, one for each stream at each of two counters."""
    size = 1 << (2 * k)
    return [[[H(seed, "F140", st, ctr, key) % size for key in range(1 << k)] for ctr in range(2)] for st in range(3)]


def two_blocks(seed, k):
    """A meet-in-the-middle on two blocks of a segment: the blocks of all keys A at the first counter in a table,
    a look-up for every pair of keys B and C, and the second block as the test. It returns whether the true triple
    is among those found, how many fit both blocks, and the look-ups."""
    F = streams140(seed, k)
    rng = random.Random(H(seed, "triple140"))
    true = tuple(rng.randrange(1 << k) for _ in range(3))
    z = [F[0][ctr][true[0]] ^ F[1][ctr][true[1]] ^ F[2][ctr][true[2]] for ctr in range(2)]
    table = defaultdict(list)
    for key in range(1 << k):
        table[F[0][0][key]].append(key)
    found, lookups = [], 0
    for kb in range(1 << k):
        for kc in range(1 << k):
            lookups += 1
            for ka in table.get(z[0] ^ F[1][0][kb] ^ F[2][0][kc], ()):
                if F[0][1][ka] ^ F[1][1][kb] ^ F[2][1][kc] == z[1]:
                    found.append((ka, kb, kc))
    return true in found, len(found), lookups


def uniform_pairs(seed, k, draws):
    """The triples that fit two uniform blocks, over draws pairs of blocks under the functions of one seed."""
    F = streams140(seed, k)
    bc = Counter((F[1][0][kb] ^ F[2][0][kc], F[1][1][kb] ^ F[2][1][kc]) for kb in range(1 << k) for kc in range(1 << k))
    rng = random.Random(H(seed, "uniform140"))
    size, total = 1 << (2 * k), 0
    for _ in range(draws):
        z = (rng.randrange(size), rng.randrange(size))
        total += sum(bc[(z[0] ^ F[0][0][ka], z[1] ^ F[0][1][ka])] for ka in range(1 << k))
    return total


k, trials140, draws140 = 6, 64, 512
real = [two_blocks(seed, k) for seed in range(trials140)]
fit_real = sum(r[1] for r in real) / trials140
fit_fake = sum(uniform_pairs(seed, k, draws140) for seed in range(8)) / (8 * draws140)
check(all(r[0] for r in real) and abs(fit_real - 1 - 2**-k) < 0.05 and abs(fit_fake - 2**-k) < 0.5 * 2**-k,
      f"keys of {k} bits on blocks of {2 * k}, two blocks of a segment: a meet-in-the-middle of {real[0][2]} look-ups "
      f"finds the true triple in all {trials140} trials, among {fit_real:.2f} triples that fit both blocks on "
      f"average; for {8 * draws140} pairs of uniform blocks it finds {fit_fake:.4f} on average, 2^-k = {2**-k:.4f}")

sys.exit(1 if failed else 0)
