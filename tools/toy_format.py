#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The format at toy sizes (ANALYSIS.md, sections 3.2, 7.7 and 7.8). It is the model of section 3.2 with small
# numbers in the place of 512, 256 and 96: a keyed random function R with keys and values of k bits in the place
# of HMAC-SHA-512, and a random permutation pi in the place of the 20 rounds of ChaCha20, on a state of
# a + h + c + v bits: a field of a bits for the constants, a key of h = k/2 bits, a counter of c bits and a nonce
# of v bits. The block function is pi(x) + x, added field by field, and a block of the format is the XOR of the
# block function at three states: the keys A, B and C of its segment, the number of the block modulo 2^c as the
# counter, and the three nonces of its file. Salts have s bits; salts and nonces are drawn among the values that
# are not 0, and the three nonces of a file differ. A key file makes a file at the level n as section 1 says:
# the MAC key and the mask from R under its key at the messages mac and pad with the salt, and the tweak key at
# the message tweak with the salt, n and the nonces; keys A and B of segment g as the two halves of R under the
# tweak key at the message AB with the salt and g, and key C as the half of R at the message C with the salt and
# g // 2 that the parity of g chooses; and the tag from R under the MAC key over the body, which holds the salt,
# n, the nonces and the blocks. A file submitted is checked under the key of the key file that it is submitted
# to, and decrypted if its tag checks. The randomness of a run is drawn value by value from a seed, so that two
# worlds of the derivation can run on the same randomness and be compared answer by answer.
#
# The attacker of parts 1, 2 and 4 makes files with every key file at the levels 0 and 1; submits files of
# other key files, altered files, files with any salt, level and nonces, and files built from keys that it
# derived from a guess; evaluates R at the messages of the keys, of the segments and at bodies, under guesses
# and under values that it got; and calls pi and its inverse at the nonces of the files, with keys that it
# computed or guessed. There are three salts, three nonces and a counter of one bit, so files share salts
# within a key file and between key files, files share nonces, files of one key file share a salt, a level
# and their three nonces, key files make the salts of foreign files submitted to them before, and blocks of
# one file share a counter.
#
#   1. Steps 1 to 3 of section 3.2. World 0 with the checks of the files submitted made at the end of the
#      run runs alike with world 0 until a file passes its check. With R programmed from the first file of
#      an instance to rho_j and mu_(j,s), where a point that the attacker evaluated before keeps its value,
#      it runs alike with world 3 unless one of the events of the derivation happens: the attacker evaluates
#      R under the key of a key file at a message of the keys with a salt that the key file makes, or under
#      the MAC key of an instance at a body with its salt, before or after the key file makes the salt; two
#      key files have one key; two key files that make one salt have one MAC key for it. The frequency of
#      each event in world 3 is set beside the count of the derivation for it.
#   2. Step 4a. World 3 with R programmed from the first file of an instance (j, s, n, nonces) at the
#      messages of its segments, to its function theta, runs alike with world 4a unless the attacker
#      evaluates R under the tweak key of an instance at the message of a segment with its salt, or two
#      instances with one salt have one tweak key.
#   3. Step 4b, with segments of 1, 2 and 4 blocks: a block is the XOR of the block function at its three
#      states, under the uniform keys of its segment, and world 4a with pi drawn value by value runs alike
#      with world 4 unless the attacker reaches the three states of a block (it calls pi at each of them, or
#      at two of them and the inverse of pi at the value that gives the block at the third), two streams of
#      blocks have one state, or the inverse of pi answers with the state of a block.
#   4. The checks find a wrong derivation: a world 3 with one function mu for every salt, an event list of
#      steps 1 to 3 that counts only the evaluations made after the key file makes the salt, a world 4a with
#      one function for every file, and step 4b without the event of the three states reached leave runs
#      that differ without an event of their lists.
#   5. Attacks in the real and the ideal world, set beside the terms of the bound at these sizes: a key
#      search at the salt that the most key files make, which stays below q_h/2^k where the bound has
#      eta q_h/2^k; files submitted to a key file that does not make their salt, built against the
#      attacker's evaluations, whose exact probability of acceptance stays below (c + w + 2 + 2m')/2^k; and
#      two files of one key file at one level with one salt, one triple of nonces and one message, which are
#      one file and reach q(q-1)/(2(2^s-1)N_3) for N_3 triples of nonces.
#   6. Section 7.7, one block for a key. With random functions from keys of k bits to blocks of 2k bits, the
#      ratio of 256 to 512, one stream leaves a wrong block a fitting key with 2^-k, two streams leave about
#      one pair for every value, which a meet-in-the-middle finds, and three streams about 2^k triples, the
#      count over all of them showing about sqrt(2/pi)/2 2^(-k/2) per block. An attacker that calls pi at
#      every key of the three streams of a block has the event of the three states in every run, and gains
#      no more than the count over the triples.
#   7. Section 7.8, many blocks for a key. With random functions from keys of k bits to blocks of 2k bits at
#      two counters, a meet-in-the-middle over the keys of the three streams finds the true triple among
#      about 1 + 2^-k that fit both blocks, where two uniform blocks have 2^-k on average.
#
# Parts 1 to 3 show that the lists of events are complete at these sizes; what the events cost is the count
# of the derivation, which they set beside their frequencies for these attackers. Parts 5 to 7 show what
# their attacks reach, not that no attack reaches more. The script needs Python 3 and nothing else, takes no
# argument and about 20 seconds, and exits with 1 if a check fails. The runs have fixed seeds.
#
#   tools/toy_format.py

import hashlib
import math
import random
import sys
from collections import Counter, defaultdict
from math import factorial

failed = False
LABELS = ("tweak", "mac", "pad")  # the messages of a salt under K: 93 and 54 bytes in the format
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
    """The sum of section 3.2 for q draws, at most u of them counted, among n values."""
    return sum(min(1.0, q**t / (factorial(t) * n ** (t - 1))) for t in range(1, u + 1))


class Fields:
    """A state of the block function: fields of the given widths, the constants first."""

    def __init__(self, widths):
        self.widths = widths
        self.bits = sum(widths)
        self.vb = 1 << self.bits
        self.const = EXPA >> (32 - widths[0])

    def state(self, key, ctr, nonce):
        _, k, c, v = self.widths
        return (((self.const << k | key) << c | ctr) << v) | nonce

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
        """The block that the block function gives at the state x when pi(x) = y."""
        return self.join([(p + q) % (1 << wd) for p, q, wd in zip(self.split(y), self.split(x), self.widths)])

    def yof(self, x, z):
        """The value y of pi at x for which the block function gives z."""
        return self.join([(p - q) % (1 << wd) for p, q, wd in zip(self.split(z), self.split(x), self.widths)])


def tweak_message(inst):
    """The message of the tweak key of an instance (j, s, n, nonces)."""
    return ("key", inst[1], "tweak", inst[2], inst[3])


class World(Fields):
    """One run of the format. Messages hold the salt as their second item: ("key", s, "mac"), ("key", s, "pad"),
    ("key", s, "tweak", n, nonces) under K; ("seg", s, "AB", g) and ("seg", s, "C", g // 2) under a tweak key;
    ("body", s, n, nonces, blocks) under a MAC key. The kind says which world:
         real    world 0: R and pi, and unseal answers at once
         defer   world 0 with the check of every file submitted made at the end of the run
         prog    defer, with R programmed from the first file of an instance: rho_j at the messages mac and pad
                 with s under K_j from the first file of (j, s), and at the message tweak with s, n and the
                 nonces from the first file of (j, s, n, nonces); mu_(j,s) at the bodies with s under the MAC
                 key of (j, s); a point that the attacker evaluated before keeps its value
         w3      world 3 of section 3.2: rho_j and mu_(j,s) for the format, R for the attacker
         w3salt  world 3 with one function mu for every salt, that of the first key file that makes it
         prog4a  world 3 with R programmed from the first file of an instance (j, s, n, nonces) at the
                 messages of its segments under its tweak key, to the function theta of the instance
         w4a     world 4a: theta of the instance for the keys of the segments, R for the attacker
         w4file  world 4a with one function for every file: theta of the instance for its first file, and a
                 function of its own for every other file
         w4      the ideal world: blocks and tags uniform, and pi for the attacker from a permutation that the
                 files do not use"""

    def __init__(self, kind, seed, k, a, c, v, s, u):
        self.h = k // 2
        super().__init__((a, self.h, c, v))
        self.kind, self.seed, self.u = kind, seed, u
        self.k, self.c, self.v = k, c, v
        self.vk, self.vh, self.vc, self.vv, self.vs = 1 << k, 1 << self.h, 1 << c, 1 << v, 1 << s
        self.K = [H(seed, "K", j) % self.vk for j in range(u)]
        self.made = []  # a dict for every file made
        self.makers = defaultdict(list)  # salt -> the key files that make it, in the order of their first file
        self.insts = defaultdict(list)  # salt -> the instances (j, s, n, nonces) with it, in the same order
        self.born = {}  # (j, s) -> the place in the trace of the first file of the instance
        self.submitted = []  # (j, body, tag)
        self.trace = []  # what the attacker sees
        self.a_R, self.a_pi = [], []  # the attacker's evaluations, with their place in the trace
        self.seen = {}  # worlds prog and prog4a: the points that the attacker evaluated, with their values
        self.prog_key, self.prog_mac, self.prog_tw = {}, {}, {}
        self.fwd, self.bwd = {}, {}  # pi as drawn so far; in world 4 the attacker's permutation only

    def pi(self, forward, x, name="pi"):
        """pi (forward) or its inverse at x, drawn value by value."""
        table, back = (self.fwd, self.bwd) if forward else (self.bwd, self.fwd)
        if x not in table:
            val, attempt = H(self.seed, name, forward, x) % self.vb, 0
            while val in back:
                attempt += 1
                val = H(self.seed, name, forward, x, attempt) % self.vb
            table[x], back[val] = val, x
        return table[x]

    # The randomness: R, rho_j, mu_(j,s) and theta of an instance as functions of the seed.
    def Rb(self, key, msg):
        return H(self.seed, "R", key, msg) % self.vk

    def rho(self, j, msg):
        return H(self.seed, "rho", j, msg) % self.vk

    def mu(self, j, s, body):
        return H(self.seed, "mu", j, s, body) % self.vk

    def theta(self, inst, msg):
        return H(self.seed, "theta", inst, msg) % self.vk

    def Rp(self, key, msg):
        """R of the worlds prog and prog4a: programmed at the points of the instances, except where the
        attacker evaluated it before."""
        if (key, msg) in self.seen:
            return self.seen[(key, msg)]
        if self.kind == "prog":
            if msg[0] == "key" and (key, msg) in self.prog_key:
                return self.prog_key[(key, msg)]
            if msg[0] == "body" and (key, msg[1]) in self.prog_mac:
                return self.mu(self.prog_mac[(key, msg[1])], msg[1], msg)
        if self.kind == "prog4a" and msg[0] == "seg" and (key, msg[1]) in self.prog_tw:
            return self.theta(self.prog_tw[(key, msg[1])], msg)
        return self.Rb(key, msg)

    def split_keys(self, ab, cc, g):
        """Keys A, B and C of segment g from the value for A and B and the value for C of its pair."""
        return ab >> self.h, ab % self.vh, cc >> self.h if g % 2 == 0 else cc % self.vh

    def seg_keys(self, under, s, g):
        return self.split_keys(under(("seg", s, "AB", g)), under(("seg", s, "C", g // 2)), g)

    def block(self, keys, l, nonces):
        """The keystream of block l under the keys of its segment, and its three states."""
        xs = [self.state(T, l % self.vc, nu) for T, nu in zip(keys, nonces)]
        z = 0
        for x in xs:
            z ^= self.zof(x, self.pi(True, x))
        return z, xs

    def seal(self, j, message, n):
        i = len(self.made)
        s = 1 + H(self.seed, "salt", i) % (self.vs - 1)
        nonces = tuple(random.Random(H(self.seed, "nonces", i)).sample(range(1, self.vv), 3))
        inst, tw, mac = (j, s, n, nonces), ("key", s, "tweak", n, nonces), ("key", s, "mac")
        first = j not in self.makers[s]
        if first:
            self.makers[s].append(j)
            self.born[(j, s)] = len(self.trace)
        first4 = inst not in self.insts[s]
        if first4:
            self.insts[s].append(inst)
        if self.kind == "prog":  # program the points of the instance, unless another key file did
            if first:
                for lab in ("mac", "pad"):
                    self.prog_key.setdefault((self.K[j], ("key", s, lab)), self.rho(j, ("key", s, lab)))
            if first4:
                self.prog_key.setdefault((self.K[j], tw), self.rho(j, tw))
            if first:
                self.prog_mac.setdefault((self.Rp(self.K[j], mac), s), j)
        elif self.kind == "prog4a" and first4:
            self.prog_tw.setdefault((self.rho(j, tw), s), inst)
        if self.kind in ("real", "defer"):
            tk, mk = self.Rb(self.K[j], tw), self.Rb(self.K[j], mac)
        elif self.kind == "prog":
            tk, mk = self.Rp(self.K[j], tw), self.Rp(self.K[j], mac)
        else:
            tk, mk = self.rho(j, tw), self.rho(j, mac)
        if self.kind == "w4a" or (self.kind == "w4file" and first4):
            under = lambda msg: self.theta(inst, msg)
        elif self.kind == "w4file":
            under = lambda msg: H(self.seed, "theta-file", i, msg) % self.vk
        elif self.kind == "prog4a":
            under = lambda msg: self.Rp(tk, msg)
        else:
            under = lambda msg: self.Rb(tk, msg)
        blocks, states = [], []
        for l, m in enumerate(message):
            if self.kind == "w4":
                z, xs = H(self.seed, "z", i, l) % self.vb, []
            else:
                z, xs = self.block(self.seg_keys(under, s, l >> n), l, nonces)
            blocks.append(m ^ z)
            states.append(xs)
        body = ("body", s, n, nonces, tuple(blocks))
        if self.kind in ("real", "defer"):
            tag = self.Rb(mk, body)
        elif self.kind == "prog":
            tag = self.Rp(mk, body)
        elif self.kind == "w3salt":
            tag = self.mu(self.makers[s][0], s, body)
        elif self.kind == "w4":
            tag = H(self.seed, "tag", i) % self.vk
        else:
            tag = self.mu(j, s, body)
        self.made.append({"i": i, "j": j, "s": s, "n": n, "nonces": nonces, "inst": inst, "body": body, "tag": tag,
                          "states": states})
        self.trace.append(("seal", j, body, tag))
        return body, tag

    def decrypt(self, j, body):
        _, s, n, nonces, blocks = body
        tk = self.Rb(self.K[j], ("key", s, "tweak", n, nonces))
        return tuple(block ^ self.block(self.seg_keys(lambda msg: self.Rb(tk, msg), s, l >> n), l, nonces)[0]
                     for l, block in enumerate(blocks))

    def unseal(self, j, body, tag):
        self.submitted.append((j, body, tag))
        answer = "error"
        if self.kind == "real" and self.Rb(self.Rb(self.K[j], ("key", body[1], "mac")), body) == tag:
            answer = ("message", self.decrypt(j, body))
        self.trace.append(("unseal", j, body, tag, answer))
        return answer

    def mu3(self, j, s, body):
        return self.mu(self.makers[s][0] if self.kind == "w3salt" else j, s, body)

    def checks(self):
        """The check of every file submitted, made at the end of the run."""
        out = []
        for j, body, tag in self.submitted:
            s = body[1]
            mac = ("key", s, "mac")
            if self.kind in ("real", "defer"):
                out.append(self.Rb(self.Rb(self.K[j], mac), body) == tag)
            elif self.kind == "prog":
                out.append(self.Rp(self.Rp(self.K[j], mac), body) == tag)
            elif self.kind == "w4":
                out.append(False)
            elif j in self.makers[s]:  # world 3: the instance makes the salt, before or after
                out.append(self.mu3(j, s, body) == tag)
            else:  # with R, where the MAC key of a key file that makes s stands for the function of its instance
                mk = self.Rb(self.K[j], mac)
                owner = next((jj for jj in self.makers[s] if self.rho(jj, mac) == mk), None)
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
        val = self.pi(forward, x, "pa" if self.kind == "w4" else "pi")
        self.a_pi.append((forward, x, val))
        self.trace.append(("pi", forward, x, val))
        return val


def attack(w, seed, steps):
    """The attacker of parts 1, 2 and 4: its choices depend on its seed and on what it has seen."""
    rng = random.Random(H(seed, "attacker"))
    files, got, keys, derived = [], [], [], defaultdict(dict)

    def salt():
        return 1 + rng.randrange(w.vs - 1)

    def nonces():
        return tuple(rng.sample(range(1, w.vv), 3))

    def level():
        return rng.randrange(2)

    def seg_message():
        return ("seg", salt(), rng.choice(("AB", "C")), rng.randrange(3))

    def key_message(lab, s, n, nc):
        return ("key", s, "tweak", n, nc) if lab == "tweak" else ("key", s, lab)

    for _ in range(steps):
        r = rng.random()
        if r < 0.26 or not files:
            j = rng.randrange(w.u)
            message = [rng.randrange(w.vb) for _ in range(rng.randint(1, 3))]
            body, tag = w.seal(j, message, level())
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
                full = [(g, d) for g, d in sorted(derived.items()) if "tweak" in d and "mac" in d]
                if way >= 3 and full:  # a file built from the keys derived from a guess, with their salt, n, nonces
                    (_, s, n, nc), d = full[rng.randrange(len(full))]
                    blocks = []
                    for l in range(rng.randint(1, 2)):
                        g = l >> n
                        T = w.split_keys(w.eval_R(d["tweak"], ("seg", s, "AB", g)),
                                         w.eval_R(d["tweak"], ("seg", s, "C", g // 2)), g)
                        z = 0
                        for key, nu in zip(T, nc):
                            x = w.state(key, l % w.vc, nu)
                            z ^= w.zof(x, w.eval_pi(True, x))
                        blocks.append(rng.randrange(w.vb) ^ z)
                    body = ("body", s, n, nc, tuple(blocks))
                    tag = w.eval_R(d["mac"], body)
                else:  # a fresh body with any salt, level and nonces
                    body = ("body", salt(), level(), nonces(), tuple(rng.randrange(w.vb) for _ in range(rng.randint(1, 2))))
                    tag = rng.randrange(w.vk)
            if not any((j, body, tag) == (x[0], x[1], x[2]) for x in files):
                w.unseal(j, body, tag)
        elif r < 0.80:
            way = rng.randrange(4)
            if way == 0:  # a guess of the key of a key file at a message of a salt, or more of one
                if derived and rng.random() < 0.5:
                    g, s, n, nc = rng.choice(sorted(derived))
                else:
                    g, s, n, nc = rng.randrange(w.vk), salt(), level(), nonces()
                lab = rng.choice(LABELS)
                derived[(g, s, n, nc)][lab] = w.eval_R(g, key_message(lab, s, n, nc))
                got.append(derived[(g, s, n, nc)][lab])
            elif way == 1:  # a guess of a MAC key, at a body made
                w.eval_R(rng.randrange(w.vk), files[rng.randrange(len(files))][1])
            elif way == 2 and got:  # under a value got before: a body, a message of a segment or of the keys
                key, pick = rng.choice(got), rng.randrange(3)
                msg = (files[rng.randrange(len(files))][1] if pick == 0 else seg_message() if pick == 1
                       else key_message(rng.choice(LABELS), salt(), level(), nonces()))
                val = w.eval_R(key, msg)
                got.append(val)
                if pick == 1:
                    keys += [val >> w.h, val % w.vh]
            else:  # a guess of a tweak key at a message of a segment
                val = w.eval_R(rng.randrange(w.vk), seg_message())
                got.append(val)
                keys += [val >> w.h, val % w.vh]
        else:
            _, body, _, message = files[rng.randrange(len(files))]
            nu = rng.choice(body[3]) if rng.random() < 0.7 else 1 + rng.randrange(w.vv - 1)
            if rng.random() < 0.6:  # pi at a state with a key that it computed or guessed
                key = rng.choice(keys) if keys and rng.random() < 0.5 else rng.randrange(w.vh)
                w.eval_pi(True, w.state(key, rng.randrange(w.vc), nu))
            else:  # its inverse at a value made from a block of a file and a guess of a key
                l = rng.randrange(len(message))
                x = w.state(rng.randrange(w.vh), l % w.vc, nu)
                w.eval_pi(False, w.yof(x, body[4][l] ^ message[l]))
    return w


def events_13(w, after_only=False):
    """The events of steps 1 to 3 in a run of world 3; with after_only, the evaluations made before the
    key file makes the salt are left out."""
    ev = set()
    for key, msg, _, at in w.a_R:
        if msg[0] not in ("key", "body"):
            continue
        s = msg[1]
        for j in w.makers.get(s, []):
            if after_only and at < w.born[(j, s)]:
                continue
            if msg[0] == "key" and key == w.K[j]:
                ev.add("key of a key file")
            if msg[0] == "body" and key == w.rho(j, ("key", s, "mac")):
                ev.add("MAC key of an instance")
    if len(set(w.K)) < w.u:
        ev.add("two key files, one key")
    for s, js in w.makers.items():
        if len({w.rho(j, ("key", s, "mac")) for j in js}) < len(js):
            ev.add("one MAC key for one salt")
    return ev


def pairs(groups):
    return sum(len(x) * (len(x) - 1) // 2 for x in groups)


def counts_13(w):
    """The counts of the derivation for the events of steps 1 to 3 in a run of world 3, in the form that
    the derivation takes their expected value: the evaluations times the key files that make the salt,
    over 2^k, and so on. The bound puts eta, which bounds the expected largest number of these key files,
    in the place of that number."""
    c = Counter()
    for key, msg, _, _ in w.a_R:
        if msg[0] in ("key", "body"):
            c["key of a key file" if msg[0] == "key" else "MAC key of an instance"] += len(w.makers.get(msg[1], [])) / w.vk
    c["two key files, one key"] = w.u * (w.u - 1) / (2 * w.vk)
    c["one MAC key for one salt"] = pairs(w.makers.values()) / w.vk
    for j, body, tag in w.submitted:
        s = body[1]
        if j in w.makers[s]:
            c["a file submitted passes"] += 1 / w.vk
        else:
            keys_tau = {key for key, msg, val, _ in w.a_R if msg == body and val == tag}
            cc = sum(1 for key, msg, val, _ in w.a_R if msg == ("key", s, "mac") and val in keys_tau)
            c["a file submitted passes"] += (cc + len(keys_tau) + 2 + 2 * len(w.makers[s])) / w.vk
    return c


def events_4a(w):
    """The events of step 4a in a run of world 4a."""
    ev = set()
    for key, msg, _, _ in w.a_R:
        if msg[0] == "seg" and any(w.rho(inst[0], tweak_message(inst)) == key for inst in w.insts.get(msg[1], [])):
            ev.add("tweak key of an instance")
    for s, insts in w.insts.items():
        if len({w.rho(inst[0], tweak_message(inst)) for inst in insts}) < len(insts):
            ev.add("one tweak key for one salt")
    return ev


def counts_4a(w):
    c = Counter()
    for key, msg, _, _ in w.a_R:
        if msg[0] == "seg":
            c["tweak key of an instance"] += len(w.insts.get(msg[1], [])) / w.vk
    c["one tweak key for one salt"] = pairs(w.insts.values()) / w.vk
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
    file that makes the salt of a foreign file submitted to it before, two files of one instance (j, s, n,
    nonces), and a file whose counter wraps."""
    one = len({(f["j"], f["s"]) for f in w.made}) < len(w.made)
    two = any(len(js) > 1 for js in w.makers.values())
    later, made, foreign = False, defaultdict(set), defaultdict(set)
    for entry in w.trace:
        if entry[0] == "seal":
            j, s = entry[1], entry[2][1]
            later |= s in foreign[j] and s not in made[j]
            made[j].add(s)
        elif entry[0] == "unseal" and entry[2][1] not in made[entry[1]]:
            foreign[entry[1]].add(entry[2][1])
    instance = len({f["inst"] for f in w.made}) < len(w.made)
    wraps = any(len(f["states"]) > w.vc for f in w.made)
    return one, two, later, instance, wraps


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


SIZES = (8, 4, 1, 2, 2, 4)  # k, a, c, v, s, u: keys and values of 8 bits, keys of the streams of 4, constants of
# 4, a counter of one bit, three nonces, three salts, four key files
STEPS, RUNS = 40, 1500
seeds = range(RUNS)

print(f"1. Steps 1 to 3 of section 3.2: k = {SIZES[0]}, a state of {SIZES[1] + SIZES[0] // 2 + SIZES[2] + SIZES[3]} "
      f"bits, a counter of {SIZES[2]} bit, {2**SIZES[3] - 1} nonces, {2**SIZES[4] - 1} salts, {SIZES[5]} key files, "
      f"levels 0 and 1, {STEPS} queries and evaluations a run, {RUNS} runs")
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
      f"before: {sum(x[2] for x in sh)}; with two files of one instance: {sum(x[3] for x in sh)}; with a file whose "
      f"counter wraps: {sum(x[4] for x in sh)}")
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
check(unexplained == 0, f"world 3 with R programmed at the segments and world 4a differ in {sum(r[0] for r in runs4a)} "
                        f"runs, all of them with an event of the list; {sum(1 for r in runs4a if not r[1])} runs "
                        f"without an event, alike in all answers and checks")
frequencies(runs4a, counts_4a, ("tweak key of an instance", "one tweak key for one salt"))


class World4b(Fields):
    """Step 4b of section 3.2: the blocks of files at the level n. A block is the XOR of the block function at its
    three states, which have the keys of its segment and the nonces of the file, three that differ. The keys
    have k bits and are uniform, as in world 4a: keys A and B of segment g are the halves of theta at the
    instance (key file, salt, n, nonces), the word AB and g; key C is the half of theta at the instance, the word
    C and g // 2 that the parity of g chooses. The states of the blocks of a segment differ in the counter, which
    has c bits, and a segment of 2^n blocks with n <= c never crosses its wrap. The kind says which world:
         w4lazy  world 4a with pi drawn value by value, coupled with world 4: a block takes the value z of
                 world 4, and pi gets a value at a state of a block only when the attacker reaches it: the
                 value of world 4 while another state of the block has none, and for the last of the three
                 the value that gives z, which the inverse of pi answers with that state
         w4      world 4: blocks and tags uniform, and pi for the attacker from a permutation that the
                 files do not use"""

    def __init__(self, kind, seed, n, k, a, c, v, s, u):
        super().__init__((a, k, c, v))
        self.kind, self.seed, self.n, self.u = kind, seed, n, u
        self.k, self.c, self.v = k, c, v
        self.vk, self.vc, self.vv, self.vs = 1 << k, 1 << c, 1 << v, 1 << s
        self.made, self.trace, self.a_pi = [], [], []
        self.fwd, self.bwd, self.mu_lazy = {}, {}, {}
        self.pending = defaultdict(list)  # a state of a block at which pi has no value yet -> the blocks
        self.open = {}  # a block -> its states without a value, and what their block functions must give

    def keys(self, inst, l):
        g = l >> self.n
        ab = H(self.seed, "theta", inst, "AB", g) % (1 << 2 * self.k)
        cc = H(self.seed, "theta", inst, "C", g // 2) % (1 << 2 * self.k)
        return ab >> self.k, ab % self.vk, cc >> self.k if g % 2 == 0 else cc % self.vk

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
        inst = (j, s, self.n, nonces)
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


def attack4b(w, seed, steps, longest=4):
    """The attacker of step 4b: it makes files of up to longest blocks; calls pi at the three inputs of block 0
    of its first file with the keys in turn, and at the inputs of other blocks with keys of its own; and calls
    the inverse of pi at values of its own."""
    rng = random.Random(H(seed, "attacker4b"))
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


def reach_4b(w):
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


def events_4b(w, without=()):
    """The events of step 4b in a run of world 4, with the states that world 4a gives the blocks."""
    ev = set()
    answered = {val for forward, _, val in w.a_pi if not forward}
    if reach_4b(w)[0]:
        ev.add("the three states of a block reached")
    st = Counter(x for _, _, _, x in streams_of(w))
    if any(n > 1 for n in st.values()):
        ev.add("two streams of blocks, one state")
    if any(x in answered for x in st):
        ev.add("pi^-1 answers with the state of a block")
    return ev - set(without)


def counts_4b(w):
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


SIZES4B = (4, 2, 2, 3, 2, 2)  # k, a, c, v, s, u: keys of 4 bits on a state of 11, a counter of 2 bits, seven nonces
STEPS4B = 80
print(f"3. Step 4b: keys of the streams of {SIZES4B[0]} bits, a state of {sum(SIZES4B[:4])} bits, a counter of "
      f"{SIZES4B[2]} bits, {2**SIZES4B[3] - 1} nonces, three for every file, {2**SIZES4B[4] - 1} salts, {SIZES4B[5]} key "
      f"files, files of up to 4 blocks, {STEPS4B} queries and calls a run, {RUNS} runs at each level")
runs4b = []
for n in (0, 1, 2):
    runs = []
    for seed in seeds:
        wa = attack4b(World4b("w4lazy", seed, n, *SIZES4B), seed, STEPS4B)
        wb = attack4b(World4b("w4", seed, n, *SIZES4B), seed, STEPS4B)
        runs.append((wa.trace != wb.trace, events_4b(wb), wb, wa))
    runs4b += runs
    unexplained = sum(1 for differ, ev, _, _ in runs if differ and not ev)
    segments = sum(1 for _, _, w, _ in runs if any(len(f["states"]) > 1 for f in w.made))
    check(unexplained == 0 and (n == 0 or segments > RUNS // 2),
          f"segments of {2**n} block{'s' if n else ''}: world 4a with pi drawn value by value and world 4 differ in "
          f"{sum(r[0] for r in runs)} runs, all of them with an event of the list; {sum(1 for r in runs if not r[1])} "
          f"runs without an event, alike in all answers"
          + (f"; {segments} runs with a segment of more than one block" if n else ""))
    frequencies(runs, counts_4b, ("the three states of a block reached", "two streams of blocks, one state",
                                  "pi^-1 answers with the state of a block"))

print("4. A wrong derivation is found")
wrong = compare("prog", "w3salt", seeds, SIZES, STEPS, events_13, True)
odd = [w for differ, ev, w, _ in wrong if differ and not ev]
check(odd and all(any(len(js) > 1 for js in w.makers.values()) for w in odd),
      f"a world 3 with one function mu for every salt, that of the first key file that makes it, differs from "
      f"world 0 in {len(odd)} runs without an event of the list, each of them with a salt that two key files make")
late = sum(1 for differ, _, w, _ in runs13 if differ and not events_13(w, after_only=True))
check(late > 0, f"an event list of steps 1 to 3 without the evaluations made before the key file makes the salt "
                f"leaves {late} runs that differ unexplained")
wrong4a = compare("prog4a", "w4file", seeds, SIZES, STEPS, events_4a, True)
odd = [w for differ, ev, w, _ in wrong4a if differ and not ev]
check(odd and all(shared(w)[3] for w in odd),
      f"a world 4a with one function for every file differs from world 3 in {len(odd)} runs without an event of "
      f"the list, each of them with two files of one instance: one key file, salt, level and triple of nonces")
one_state = sum(1 for _, _, w, _ in runs4b if any(x in {y for fw, y, _ in w.a_pi if fw} for f in w.made
                                                  for xs in f["states"] for x in xs))
n_wrong = sum(1 for differ, _, w, _ in runs4b if differ and not events_4b(w, ("the three states of a block reached",)))
check(n_wrong > 0 and one_state > sum(r[0] for r in runs4b),
      f"step 4b without the event of the three states reached leaves {n_wrong} of its {len(runs4b)} runs that differ "
      f"unexplained; calls of pi meet a state of a block in {one_state} runs, more than differ")
n_inverse = sum(1 for _, _, w, _ in runs4b if reach_4b(w)[1])
n_only = sum(1 for differ, ev, w, _ in runs4b if differ and ev == {"the three states of a block reached"}
             and not any(all(x in {y for fw, y, _ in w.a_pi if fw} for x in xs) for f in w.made for xs in f["states"]))
check(n_only > 0, f"the inverse of pi at the value that gives a block reaches the last of its states in {n_inverse} runs, "
                  f"and in {n_only} of them the worlds differ with no other event")

print("5. Attacks, beside the terms of the bound at these sizes")


def search(seed, kind, k, a, c, v, s, u, budget):
    """Key files 0 .. u-1 make one file of one block each, the message 0, at level 0. The attacker takes the
    salt that the most key files make, guesses keys 0, 1, 2, ... at its message mac, checks each guess
    against the tag of every file with the salt, and confirms a tag that checks by decrypting the block."""
    w = World(kind, seed, k, a, c, v, s, u)
    group = defaultdict(list)
    for j in range(u):
        body, tag = w.seal(j, [0], 0)
        group[body[1]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    files = group[salt]
    g = evals = 0
    while evals + 1 + len(files) <= budget:
        mk = w.eval_R(g, ("key", salt, "mac"))
        evals += 1
        for body, tag in files:
            evals += 1
            if w.eval_R(mk, body) == tag:
                _, _, n, nonces, blocks = body
                tk = w.eval_R(g, ("key", salt, "tweak", n, nonces))
                T = w.split_keys(w.eval_R(tk, ("seg", salt, "AB", 0)), w.eval_R(tk, ("seg", salt, "C", 0)), 0)
                z = 0
                for key, nu in zip(T, nonces):
                    x = w.state(key, 0, nu)
                    z ^= w.zof(x, w.eval_pi(True, x))
                if blocks[0] ^ z == 0:
                    g += 1
                    return 1, len(files), g, len(w.a_R), len(w.a_pi), any(w.K[j] < g for j in w.makers[salt])
        g += 1
    return 0, len(files), g, len(w.a_R), len(w.a_pi), any(w.K[j] < g for j in w.makers[salt])


k, a, c, v, s, u, budget, trials = 12, 2, 1, 3, 3, 8, 512, 4000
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
spread_j = Counter(r[1] for r in real)
print(f"        {u} key files with a file each, keys of {k} bits, {ns} salts; key files J at the salt of the most of "
      f"them: " + ", ".join(f"{m} in {n} runs" for m, n in sorted(spread_j.items())))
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
    message mac of its salt under half of the keys. way 0: a body of its own, with the value that comes most
    often for the tag; way 1: the file of one of the key files of the salt. Returns the exact probability
    that key file 0 accepts the file, over its key (uniform, not one of the other keys) and the values of R
    that nobody has evaluated, and the count (c + w + 2 + 2m')/2^k of the derivation."""
    w = World("real", seed, k, a, c, v, s, u)
    group = defaultdict(list)
    for j in range(1, u):
        body, tag = w.seal(j, [0], 0)
        group[body[1]].append((body, tag))
    salt = max(sorted(group), key=lambda x: len(group[x]))
    if way == 1:
        body, tag = group[salt][0]
        for key in range(w.vk):
            w.eval_R(key, body)
    else:
        nonces = tuple(random.Random(H(seed, "my nonces")).sample(range(1, w.vv), 3))
        body = ("body", salt, 0, nonces, (H(seed, "my block") % w.vb,))
        tag = Counter(w.eval_R(key, body) for key in range(w.vk)).most_common(1)[0][0]
    mac = ("key", salt, "mac")
    for key in range(w.vk // 2):
        w.eval_R(key, mac)
    known_x = {key: val for key, msg, val, _ in w.a_R if msg == body}  # R at x, as the attacker saw it
    for f in w.made:  # and as the format evaluated it: the tag of a file with this body
        if f["body"] == body:
            known_x.setdefault(w.Rb(w.K[f["j"]], mac), f["tag"])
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
    mm = len(w.makers[salt])
    return total / n, (cc + len(a_tau) + 2 + 2 * mm) / w.vk, cc, len(a_tau), mm


k, a, c, v, s, u, trials = 8, 4, 1, 2, 2, 7, 1500
for way, text in ((0, "a body of its own, the tag that its evaluations give most often"),
                  (1, "the file of a key file that makes the salt")):
    res = [foreign(seed, k, a, c, v, s, u, way) for seed in range(trials)]
    p, cnt = sum(r[0] for r in res) / trials, sum(r[1] for r in res) / trials
    check(p <= cnt, f"a file submitted to a key file that does not make its salt, {text}: accepted with probability "
                    f"{p:.5f}, count (c + w + 2 + 2m')/2^k {cnt:.5f} (c {sum(r[2] for r in res) / trials:.2f}, "
                    f"w {sum(r[3] for r in res) / trials:.2f}, m' {sum(r[4] for r in res) / trials:.2f} on average)")


def same_header(seed, kind, k, a, c, v, s, q):
    """One key file makes q files of one block at level 0, the message 0. The attacker answers 1 if two of
    them have one salt and one triple of nonces, and the same block and tag."""
    w = World(kind, seed, k, a, c, v, s, 1)
    seen = set()
    for _ in range(q):
        body, tag = w.seal(0, [0], 0)
        if (body, tag) in seen:
            return 1
        seen.add((body, tag))
    return 0


k, a, c, v, s, q, trials = 12, 4, 1, 2, 3, 4, 6000
ns, n3 = 2**s - 1, (2**v - 1) * (2**v - 2) * (2**v - 3)
real = sum(same_header(seed, "real", k, a, c, v, s, q) for seed in range(trials)) / trials
ideal = sum(same_header(seed, "w4", k, a, c, v, s, q) for seed in range(trials)) / trials
adv, term = real - ideal, q * (q - 1) / (2 * ns * n3)
exact = 1 - math.prod(1 - i / (ns * n3) for i in range(q))
sd = math.sqrt(exact * (1 - exact) / trials)
check(abs(adv - exact) < 5 * sd and adv <= term and adv > 0.8 * term,
      f"{q} files of one key file at one level, one block and one message, {ns} salts and {n3} triples of nonces: two "
      f"of them with one salt and one triple are one file in the real world: advantage {adv:.4f} (expected "
      f"{exact:.4f}), term q(q-1)/(2(2^s-1)N_3) {term:.4f}")

print("6. Section 7.7: one block for a key")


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
    pairs2 = xor_counts(hist[:2], size)
    empty.append(sum(1 for n in pairs2 if n == 0) / size)
    # the pairs that a meet-in-the-middle finds for a known block, on average over the pairs of keys
    fit.append(sum(n * n for n in pairs2) / (1 << (2 * k)))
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


def all_keys(seed, k, a, c, v):
    """The attacker calls pi at every key of the three streams of block 0 of a file and counts the triples of
    keys that give each value of the block: the best test of a known block against a uniform one is the
    distance between the two, which it returns."""
    w = World4b("w4", seed, 0, k, a, c, v, 2, 1)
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

print("7. Section 7.8: two blocks of a segment")


def streams2(seed, k):
    """Random functions from keys of k bits to blocks of 2k bits, one for each stream at each of two counters."""
    size = 1 << (2 * k)
    return [[[H(seed, "F140", st, ctr, key) % size for key in range(1 << k)] for ctr in range(2)] for st in range(3)]


def two_blocks(seed, k):
    """A meet-in-the-middle on two blocks of a segment: the blocks of all keys A at the first counter in a table,
    a look-up for every pair of keys B and C, and the second block as the test. It returns whether the true triple
    is among those found, how many fit both blocks, and the look-ups."""
    F = streams2(seed, k)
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
    F = streams2(seed, k)
    bc = Counter((F[1][0][kb] ^ F[2][0][kc], F[1][1][kb] ^ F[2][1][kc]) for kb in range(1 << k) for kc in range(1 << k))
    rng = random.Random(H(seed, "uniform140"))
    size, total = 1 << (2 * k), 0
    for _ in range(draws):
        z = (rng.randrange(size), rng.randrange(size))
        total += sum(bc[(z[0] ^ F[0][0][ka], z[1] ^ F[0][1][ka])] for ka in range(1 << k))
    return total


k, trials2, draws2 = 6, 64, 512
real = [two_blocks(seed, k) for seed in range(trials2)]
fit_real = sum(r[1] for r in real) / trials2
fit_fake = sum(uniform_pairs(seed, k, draws2) for seed in range(8)) / (8 * draws2)
check(all(r[0] for r in real) and abs(fit_real - 1 - 2**-k) < 0.05 and abs(fit_fake - 2**-k) < 0.5 * 2**-k,
      f"keys of {k} bits on blocks of {2 * k}, two blocks of a segment: a meet-in-the-middle of {real[0][2]} look-ups "
      f"finds the true triple in all {trials2} trials, among {fit_real:.2f} triples that fit both blocks on "
      f"average; for {8 * draws2} pairs of uniform blocks it finds {fit_fake:.4f} on average, 2^-k = {2**-k:.4f}")

sys.exit(1 if failed else 0)
