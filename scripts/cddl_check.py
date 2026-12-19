#!/usr/bin/env python3
"""Validate CBOR files against a rule of spec/self-auth-dtn.cddl.

    scripts/cddl_check.py spec/self-auth-dtn.cddl bundle-adu FILE...
    scripts/cddl_check.py spec/self-auth-dtn.cddl --corpus DIR
    scripts/cddl_check.py spec/self-auth-dtn.cddl --vectors spec/vectors/*.json

With --corpus, DIR is a fuzz corpus as `cargo run --example fuzz_corpus`
writes it: each target directory whose inputs are single wire items is
checked against the matching rule (see CORPUS).

Standard library only, so it runs anywhere CI or a reviewer has Python 3.
It implements the subset of CDDL (RFC 8610) the spec uses: uint, nint,
int, bstr, tstr, null, any; integer literals and ranges; type choices (/);
arrays with ?, *, + occurrences and member labels; group rules with group
choices (//) spliced into arrays; and the controls .size, .cbor, .cborseq.
Anything else in the spec is reported as unsupported rather than ignored.
"""

import json
import os
import re
import sys

# Fuzz-corpus directories whose inputs are one wire item each.
CORPUS = {
    "decode_bundle": "bundle-adu",
    "decode_bulletin": "bulletin-adu",
    "decode_duplicity": "duplicity-adu",
    "decode_self_auth": "self-auth-block",
    "bpsec_decode": "bpv7-bundle",
}

# ---------------------------------------------------------------------------
# CBOR
# ---------------------------------------------------------------------------


class CborError(Exception):
    pass


def cbor_item(b, i):
    """Decode one item at offset i; return (value, next offset)."""
    if i >= len(b):
        raise CborError("truncated")
    ib = b[i]
    major, ai = ib >> 5, ib & 0x1F
    i += 1
    if ai < 24:
        arg = ai
    elif ai in (24, 25, 26, 27):
        n = 1 << (ai - 24)
        if i + n > len(b):
            raise CborError("truncated")
        arg = int.from_bytes(b[i:i + n], "big")
        i += n
    elif ai == 31 and major in (4, 5):
        arg = None
    else:
        raise CborError("unsupported additional info %d" % ai)
    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major in (2, 3):
        if i + arg > len(b):
            raise CborError("truncated")
        s = bytes(b[i:i + arg])
        return (s if major == 2 else s.decode("utf-8")), i + arg
    if major == 4:
        out = []
        if arg is None:
            while True:
                if i >= len(b):
                    raise CborError("truncated")
                if b[i] == 0xFF:
                    return out, i + 1
                v, i = cbor_item(b, i)
                out.append(v)
        for _ in range(arg):
            v, i = cbor_item(b, i)
            out.append(v)
        return out, i
    if major == 7:
        if ai == 20:
            return False, i
        if ai == 21:
            return True, i
        if ai == 22:
            return None, i
    raise CborError("unsupported major type %d" % major)


def cbor_one(b):
    v, i = cbor_item(b, 0)
    if i != len(b):
        raise CborError("trailing bytes")
    return v


def cbor_seq(b):
    out, i = [], 0
    while i < len(b):
        v, i = cbor_item(b, i)
        out.append(v)
    return out


# ---------------------------------------------------------------------------
# CDDL subset
# ---------------------------------------------------------------------------

TOKEN = re.compile(
    r"\s*(?:(;[^\n]*)|(\.\.)|(//)|(\.[a-z]+)|(-?\d+)|([A-Za-z][A-Za-z0-9_-]*)|(.))"
)


def tokenize(text):
    toks = []
    for m in TOKEN.finditer(text):
        if m.group(1):
            continue
        t = next(g for g in m.groups()[1:] if g is not None)
        if not t.strip():
            continue
        toks.append(t)
    return toks


class Parser:
    def __init__(self, toks):
        self.t, self.p = toks, 0

    def peek(self, k=0):
        return self.t[self.p + k] if self.p + k < len(self.t) else None

    def take(self, want=None):
        t = self.peek()
        if want is not None and t != want:
            raise SyntaxError("expected %r, got %r near token %d" % (want, t, self.p))
        self.p += 1
        return t

    def rules(self):
        out = {}
        while self.peek() is not None:
            name = self.take()
            self.take("=")
            if self.peek() == "(":
                out[name] = ("group", self.group_choice())
            else:
                out[name] = self.type()
        return out

    def group_choice(self):
        alts = [self.paren_group()]
        while self.peek() == "//":
            self.take()
            alts.append(self.paren_group())
        return alts

    def paren_group(self):
        self.take("(")
        g = self.group(")")
        self.take(")")
        return g

    def group(self, close):
        entries = []
        while self.peek() != close:
            occ = "1"
            if self.peek() in ("?", "*", "+"):
                occ = self.take()
            if self.peek(1) == ":" and re.match(r"[A-Za-z]", self.peek() or ""):
                self.take()
                self.take(":")
            if self.peek() == "(":
                body = ("group", self.group_choice())
            else:
                body = self.type()
            entries.append((occ, body))
            if self.peek() == ",":
                self.take()
        return entries

    def type(self):
        alts = [self.type1()]
        while self.peek() == "/":
            self.take()
            alts.append(self.type1())
        return alts[0] if len(alts) == 1 else ("choice", alts)

    def type1(self):
        t = self.take()
        if t == "[":
            base = ("array", self.group("]"))
            self.take("]")
        elif re.fullmatch(r"-?\d+", t):
            lo = int(t)
            if self.peek() == "..":
                self.take()
                base = ("range", lo, int(self.take()))
            else:
                base = ("lit", lo)
        elif t in ("uint", "nint", "int", "bstr", "tstr", "null", "any"):
            base = ("prim", t)
        elif re.match(r"[A-Za-z]", t):
            base = ("ref", t)
        else:
            raise SyntaxError("unsupported token %r" % t)
        while self.peek() in (".size", ".cbor", ".cborseq"):
            ctl = self.take()
            if ctl == ".size":
                if self.peek() == "(":
                    self.take()
                    lo = int(self.take())
                    self.take("..")
                    hi = int(self.take())
                    self.take(")")
                else:
                    lo = hi = int(self.take())
                base = ("size", base, lo, hi)
            else:
                base = (ctl[1:], base, self.take())
        return base


class Checker:
    def __init__(self, rules):
        self.rules = rules
        for name, r in rules.items():
            self.resolve(r, name)

    def resolve(self, t, where):
        """Fail early on references to rules that do not exist."""
        kind = t[0]
        if kind == "ref" and t[1] not in self.rules:
            raise SyntaxError("%s: unknown rule %s" % (where, t[1]))
        if kind == "choice":
            for a in t[1]:
                self.resolve(a, where)
        if kind == "array":
            for _, e in t[1]:
                self.resolve(e, where)
        if kind == "group":
            for alt in t[1]:
                for _, e in alt:
                    self.resolve(e, where)
        if kind in ("size", "cbor", "cborseq"):
            self.resolve(t[1], where)
            if kind != "size" and t[2] not in self.rules:
                raise SyntaxError("%s: unknown rule %s" % (where, t[2]))

    def is_group(self, t):
        if t[0] == "group":
            return True
        return t[0] == "ref" and self.rules[t[1]][0] == "group"

    def alts(self, t):
        return (t if t[0] == "group" else self.rules[t[1]])[1]

    def match(self, v, t):
        kind = t[0]
        isint = isinstance(v, int) and not isinstance(v, bool)
        if kind == "lit":
            return isint and v == t[1]
        if kind == "range":
            return isint and t[1] <= v <= t[2]
        if kind == "prim":
            p = t[1]
            return {
                "uint": isint and v >= 0,
                "nint": isint and v < 0,
                "int": isint,
                "bstr": isinstance(v, bytes),
                "tstr": isinstance(v, str),
                "null": v is None,
                "any": True,
            }[p]
        if kind == "ref":
            r = self.rules[t[1]]
            if r[0] == "group":
                raise SyntaxError("group %s used as a type" % t[1])
            return self.match(v, r)
        if kind == "choice":
            return any(self.match(v, a) for a in t[1])
        if kind == "array":
            return isinstance(v, list) and len(v) in self.ends(t[1], v, 0)
        if kind == "size":
            return isinstance(v, bytes) and t[2] <= len(v) <= t[3] and self.match(v, t[1])
        if kind in ("cbor", "cborseq"):
            if not (isinstance(v, bytes) and self.match(v, t[1])):
                return False
            try:
                if kind == "cbor":
                    return self.match(cbor_one(v), ("ref", t[2]))
                inner = self.rules[t[2]]
                if inner[0] != "array":
                    raise SyntaxError(".cborseq needs an array rule")
                items = cbor_seq(v)
                return len(items) in self.ends(inner[1], items, 0)
            except CborError:
                return False
        raise SyntaxError("unsupported %r" % (t,))

    def ends(self, entries, items, i):
        """Every position at which `entries` can finish matching items[i:]."""
        if not entries:
            return {i}
        (occ, body), rest = entries[0], entries[1:]
        lo, hi = {"1": (1, 1), "?": (0, 1), "*": (0, None), "+": (1, None)}[occ]
        out = set()
        frontier, count = {i}, 0
        while frontier:
            if count >= lo:
                for p in frontier:
                    out |= self.ends(rest, items, p)
            if hi is not None and count >= hi:
                break
            nxt = set()
            for p in frontier:
                nxt |= self.one(body, items, p)
            frontier, count = nxt, count + 1
            if count > len(items) + 1:
                break
        return out

    def one(self, body, items, i):
        """Positions after matching one occurrence of `body` at i."""
        if self.is_group(body):
            out = set()
            for alt in self.alts(body):
                out |= self.ends(alt, items, i)
            return out
        if i < len(items) and self.match(items[i], body):
            return {i + 1}
        return set()


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    rules = Parser(tokenize(open(argv[1]).read())).rules()
    checker = Checker(rules)
    if argv[2] == "--corpus":
        root = argv[3]
        jobs = [
            (CORPUS[d], os.path.join(root, d, f), None)
            for d in sorted(os.listdir(root))
            if d in CORPUS
            for f in sorted(os.listdir(os.path.join(root, d)))
            if f.startswith("seed-")
        ]
    elif argv[2] == "--vectors":
        jobs = []
        for path in argv[3:]:
            doc = json.load(open(path))
            for v in doc["vectors"]:
                jobs.append((v["rule"], "%s:%s" % (path, v["name"]), bytes.fromhex(v["cbor"])))
    else:
        if argv[2] not in rules:
            print("no rule %s" % argv[2])
            return 2
        jobs = [(argv[2], f, None) for f in argv[3:]]
    bad = 0
    for rule, path, data in jobs:
        if data is None:
            data = open(path, "rb").read()
        try:
            ok = checker.match(cbor_one(data), ("ref", rule))
        except CborError as e:
            ok = False
            print("%s: not CBOR (%s)" % (path, e))
        if not ok:
            bad += 1
            print("FAIL %s: does not match %s" % (path, rule))
    print("%d checked, %d failed (%d rules)" % (len(jobs), bad, len(rules)))
    return 1 if bad or not jobs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
