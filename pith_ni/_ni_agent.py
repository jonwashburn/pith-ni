#!/usr/bin/env python3
"""ni-agent v4: one file an autonomous agent can download and run.

Needs Python 3.8 or newer and the `cryptography` package. Nothing else: the canonical
codec is inlined below, so this file works with no checkout of anything.

    python3 ni-agent.py keygen
    python3 ni-agent.py verify-gate
    python3 ni-agent.py genesis                      # add --private for a private root
    python3 ni-agent.py submit '+ observed(a, 42)'
    python3 ni-agent.py submit --batch claims.l1 --evidence batch.json
    python3 ni-agent.py verify-submission batch.json --root <root> --origin-pub <key>
    python3 ni-agent.py world --private '+ observed(a, 42)'
    python3 ni-agent.py mirror-sync --private
    python3 ni-agent.py world '? { +root:#<root> } : +observed(a, 42)'
    python3 ni-agent.py checkpoint
    python3 ni-agent.py mirror-sync
    python3 ni-agent.py compile-l1 '|= +wet(a) <= +rain(a) : #mod ^#wit'
    python3 ni-agent.py verify-attestation doc.json --nonce <hex64> --gate-sha256 <hex64>

Every command prints one JSON object. Exit status 0 means every check passed, 1 means a
check failed, 2 means the command could not run.

L1 notation (ASCII, one statement per call):

    term         head(a, b, 42)   #<hex64>   @0   %<hex64>:<len>   '<tag>:<hex64>@<cut>
    claim        + pred(a, b)     - pred(a, b)     + p(a), - q(b)      (a conjunction)
    derivation   |= +pred(a) <= +p1(a), +p2(a) : #mod ^#wit
    withdrawal   ~ #<utterance id>
    attack       ! #<target id> <= +reason(a)
    rule         :: [stratum] +head(@0) <= +body(@0) \\ +unless(@0)
    world query  ? { +root:#R, +rule:#M, +assume:+p(a) } : +q(a)
    policy       @ { act:0 scope:* => AND(KEY(#k1), ATTEST(#v1,#m1,#e1)) }
    effect       $ #right@1 => +may_pay(a) -> #recipient
    mirror sync  < #R @ 0

How names become bytes. The wire carries no text. A bare name such as `a` or `pred`
lowers to SHA-256 of its ASCII bytes, and `#<hex64>` gives the 32 bytes directly. A
term is [constructor, sort, payload] with sort 0, and its id is SHA-256(0x10 || CBOR).
Predicate and head symbols use the 32-byte symbol id itself; arguments use term ids.

What verification means here. `verify-gate` checks that the published gate source
hashes to g and that the origin key signed g against a nonce chosen in this run. That is
a software attestation and it says so; it is not a hardware measurement. `mirror-sync`
fetches every page of a root's log up to the head the server names and checks, offline:
the origin's receipt signatures, bundle hashes, the charter and its founding signatures,
each commit's intent digest, object commitments, writer signature and writer counter,
the state-root structure, and the append-only log. It reports exactly which checks ran.
It does not re-run policy or recompute the state tree.
"""
from __future__ import annotations

import argparse
import base64
import collections
import contextlib
import hashlib
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

AGENT_VERSION = "4.0.1"
DEFAULT_ORIGIN = "https://distinction.one"
USER_AGENT = "ni-agent/" + AGENT_VERSION

# The two frozen coordinates of ni v4. They are recomputed from the manifests below
# when this file is loaded, and the file refuses to run if they differ.
G_SEM_URI = "ni:///sha-256;hIwYilNv8UHDurBkzFytaWuPkOt7EVu8pBi0chaQ_78"
P_WIRE_URI = "ni:///sha-256;7NG_ZG6VFGUjWWZHuzsbSRu0fH_3-7JJHSZeZFIlSYE"

PROTOCOL_VERSION = 4
NETWORK_ID = 1

# Content tags.
TAG_TERM, TAG_UTTERANCE, TAG_MAP_LEAF, TAG_MAP_INTERNAL, TAG_CHECKPOINT = 0x10, 0x11, 0x12, 0x13, 0x14
TAG_CLAIM, TAG_DERIVATION, TAG_WITNESS, TAG_RULE_MODULE, TAG_WORLD = 0x15, 0x16, 0x17, 0x18, 0x19
TAG_G_SEM, TAG_P_WIRE, TAG_MODULE_DESC, TAG_PRINCIPAL_KEY, TAG_POLICY = 0x20, 0x21, 0x22, 0x23, 0x24
TAG_CHARTER, TAG_INTENT, TAG_OBLIGATION, TAG_REPORT, TAG_AUTH_MANIFEST = 0x25, 0x26, 0x27, 0x28, 0x29
TAG_BUNDLE, TAG_RIGHT, TAG_EFFECT, TAG_STATE_ROOT, TAG_DIR_HEADER, TAG_DIR_ENTRY = 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F

# Signature roles.
SIG_WRITER, SIG_AUTHORITY, SIG_OBSERVER, SIG_RECEIPT = 0x30, 0x31, 0x32, 0x33
SIG_SERVICE_BINDING, SIG_PROFILE_ADV = 0x37, 0x38

# Term constructors, polarities, verdicts.
TERM_ATOM, TERM_UINT, TERM_VAR, TERM_BYTES_COMMIT, TERM_APP, TERM_QUOTE = 0, 1, 2, 3, 4, 5
POL_ASSERT, POL_DENY = 0, 1
VERDICT_NAMES = {0: "IN", 1: "OUT", 2: "UNDEC", 3: "NOT_COMPUTED", 4: "UNAVAILABLE"}

# Policy nodes, act classes, scopes, suites.
POLICY_NODES = {"KEY": 0, "QUORUM": 1, "AND": 2, "OR": 3, "EXEC": 4, "ATTEST": 5, "THEORY": 6}
ACT_ASSERT, ACT_DERIVE, ACT_WITHDRAW, ACT_ATTACK = 0, 1, 2, 3
ACT_ADOPT_RULE, ACT_AMEND_POLICY, ACT_SETTLE_EFFECT, ACT_PRIVATE_READ = 4, 5, 6, 7
SCOPES = {"*": 0, "pred": 1, "claim": 2, "right": 3}
SUITE_ED25519 = 1

# Wire ops, answer tags, error codes.
OP_GENESIS, OP_COMMIT, OP_QUERY_WORLD, OP_SYNC, OP_VERIFY_PROOF = 0, 1, 2, 3, 4
RESP_RECEIPT, RESP_WORLD, RESP_ERROR, RESP_SYNC, RESP_VERIFY = 0, 1, 2, 3, 4
ERROR_NAMES = {
    1: "MALFORMED", 2: "PROFILE_MISMATCH", 3: "BAD_SIGNATURE", 4: "STALE_STATE", 5: "RATE_LIMITED",
    6: "POLICY_DENIED", 7: "POLICY_UNSATISFIABLE", 8: "BAD_OBJECT", 9: "REPLAY_CONFLICT",
    10: "RIGHT_SPENT", 11: "UNKNOWN_ROOT", 12: "INTERNAL",
}

# Wire limits.
MAX_FRAME_BYTES, MAX_CBOR_DEPTH, MAX_ARRAY_LEN, MAX_BSTR_LEN = 131072, 12, 512, 65536
MAX_SIGS_PER_BUNDLE, MAX_ACTS_PER_INTENT, MAX_FUEL_PER_QUERY, MAX_POLICY_NODES = 16, 64, 50000, 128

ZERO32 = b"\x00" * 32
U64 = 0xFFFFFFFFFFFFFFFF
SORT_ANY = 0
SOFTWARE_MODE = b"software-boundary"


class CodecError(ValueError):
    """Bytes or values outside the frozen CBOR subset."""


class L1Error(ValueError):
    """An L1 statement that does not parse or compile."""


class VerifyError(ValueError):
    """A signature, hash or structure check failed. The message names the check."""


class RunError(Exception):
    """The command could not run: no key, no root, or the service did not answer."""


# ===== canonical codec: unsigned integers, byte strings and definite arrays only ====== #

def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    if n < 0x100:
        return bytes([major << 5 | 24, n])
    if n < 0x10000:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([major << 5 | 26]) + n.to_bytes(4, "big")
    return bytes([major << 5 | 27]) + n.to_bytes(8, "big")


def cbor_encode(obj: Any, _depth: int = 1) -> bytes:
    """Canonical frozen CBOR E(x)."""
    if _depth > MAX_CBOR_DEPTH:
        raise CodecError("CBOR depth exceeded")
    if isinstance(obj, bool):
        raise CodecError("booleans are not in the frozen CBOR subset")
    if isinstance(obj, int):
        if not 0 <= obj <= U64:
            raise CodecError("only uint64 integers are allowed")
        return _head(0, obj)
    if isinstance(obj, (bytes, bytearray)):
        if len(obj) > MAX_BSTR_LEN:
            raise CodecError("byte string too long")
        return _head(2, len(obj)) + bytes(obj)
    if isinstance(obj, (list, tuple)):
        if len(obj) > MAX_ARRAY_LEN:
            raise CodecError("array too long")
        return _head(4, len(obj)) + b"".join(cbor_encode(x, _depth + 1) for x in obj)
    raise CodecError("type %s is not in the frozen CBOR subset" % type(obj).__name__)


def _read_uint(data: bytes, pos: int, info: int) -> Tuple[int, int]:
    if info < 24:
        return info, pos
    if info > 27:
        raise CodecError("forbidden additional info")
    size = 1 << (info - 24)
    if pos + size > len(data):
        raise CodecError("truncated integer")
    value = int.from_bytes(data[pos:pos + size], "big")
    if value < (24 if size == 1 else 1 << (4 * size)):
        raise CodecError("integer not in shortest form")
    return value, pos + size


def _decode_at(data: bytes, pos: int, depth: int) -> Tuple[Any, int]:
    if depth > MAX_CBOR_DEPTH:
        raise CodecError("CBOR depth exceeded")
    if pos >= len(data):
        raise CodecError("unexpected end of input")
    major, info = data[pos] >> 5, data[pos] & 0x1F
    pos += 1
    if major == 0:
        return _read_uint(data, pos, info)
    if major == 2:
        n, pos = _read_uint(data, pos, info)
        if n > MAX_BSTR_LEN or pos + n > len(data):
            raise CodecError("byte string truncated or too long")
        return data[pos:pos + n], pos + n
    if major == 4:
        n, pos = _read_uint(data, pos, info)
        if n > MAX_ARRAY_LEN:
            raise CodecError("array too long")
        items = []
        for _ in range(n):
            item, pos = _decode_at(data, pos, depth + 1)
            items.append(item)
        return items, pos
    raise CodecError("forbidden CBOR major type %d" % major)


def cbor_decode(data: bytes) -> Any:
    """Strict decode of one canonical value. Trailing bytes are an error."""
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_FRAME_BYTES:
        raise CodecError("empty or oversized CBOR input")
    value, pos = _decode_at(bytes(data), 0, 1)
    if pos != len(data):
        raise CodecError("trailing bytes after the CBOR value")
    return value


def hash_tagged(tag: int, payload: Any) -> bytes:
    """H_t(x) = SHA-256(one tag byte || E(x))."""
    return hashlib.sha256(bytes([tag]) + cbor_encode(payload)).digest()


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def ni_uri(digest: bytes) -> str:
    return "ni:///sha-256;" + b64u(digest)


def sort_unique(items: Sequence[Any], what: str = "element") -> List[Any]:
    """Sort by canonical bytes and refuse duplicates."""
    paired = sorted((cbor_encode(x), x) for x in items)
    for k in range(1, len(paired)):
        if paired[k][0] == paired[k - 1][0]:
            raise CodecError("duplicate %s in a canonical set" % what)
    return [x for _, x in paired]


def principal_key_id(suite: int, raw_pub: bytes) -> bytes:
    return hash_tagged(TAG_PRINCIPAL_KEY, [suite, raw_pub])


def sig_digest(role: int, network: int, g_sem: bytes, p_wire: bytes, suite: int, key_id: bytes,
               domain: bytes, epoch: int, payload_digest: bytes) -> bytes:
    """The domain-separated 32 bytes every v4 signature signs."""
    return hash_tagged(role, [PROTOCOL_VERSION, network, g_sem, p_wire, suite, key_id, domain, epoch,
                              payload_digest])


# The frozen manifests. G_sem and P_wire are their tagged hashes.
SEMANTIC_MANIFEST = [
    PROTOCOL_VERSION,
    [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19],
    [0, 1, 2, 3, 4, 5],
    [0, 1, 2, 3, 4],
    [0, 1, 2, 3, 4, 5, 6],
    [0, 1, 2, 3, 4, 5, 6, 7],
    [1, 1, 1],
]
WIRE_PROFILE_MANIFEST = [
    PROTOCOL_VERSION,
    [1, 2, 3],
    [MAX_FRAME_BYTES, MAX_CBOR_DEPTH, MAX_ARRAY_LEN, MAX_BSTR_LEN,
     MAX_SIGS_PER_BUNDLE, MAX_ACTS_PER_INTENT, MAX_FUEL_PER_QUERY, MAX_POLICY_NODES],
    [0, 1, 2, 3, 4],
]
G_SEM = hash_tagged(TAG_G_SEM, SEMANTIC_MANIFEST)
P_WIRE = hash_tagged(TAG_P_WIRE, WIRE_PROFILE_MANIFEST)
if ni_uri(G_SEM) != G_SEM_URI or ni_uri(P_WIRE) != P_WIRE_URI:
    raise RuntimeError("this copy of ni-agent is damaged: the frozen coordinates do not recompute")


# ===== Ed25519 ======================================================================== #

def _ed25519():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        raise RunError("ni-agent needs the 'cryptography' package:  python3 -m pip install cryptography")
    return Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature


def public_key(seed: bytes) -> bytes:
    private, _, _ = _ed25519()
    from cryptography.hazmat.primitives import serialization
    return private.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign(seed: bytes, digest: bytes) -> bytes:
    private, _, _ = _ed25519()
    return private.from_private_bytes(seed).sign(digest)


def signature_ok(pub: bytes, sig: bytes, digest: bytes) -> bool:
    _, public, invalid = _ed25519()
    try:
        public.from_public_bytes(pub).verify(sig, digest)
        return True
    except (invalid, ValueError):
        return False


# ===== L1: parser and compiler ======================================================== #

def name_id(name: str) -> bytes:
    """A bare name lowers to SHA-256 of its ASCII bytes."""
    return hashlib.sha256(name.encode("ascii")).digest()


Token = collections.namedtuple("Token", "kind text pos")
_LEX = re.compile(r"""
    (?P<space>\s+)
  | (?P<hex>[0-9a-fA-F]{64})(?![0-9A-Za-z_])
  | (?P<int>0x[0-9a-fA-F]+|[0-9]+)(?![0-9A-Za-z_])
  | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<sym>\|=|<=|=>|->|::|[()\[\]{},:;+\-~!?$\\@<#%'^*])
""", re.X)
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


def _lex(text: str) -> List[Token]:
    if not isinstance(text, str) or not text.isascii():
        raise L1Error("L1 is ASCII only")
    out, pos = [], 0
    while pos < len(text):
        m = _LEX.match(text, pos)
        if not m:
            raise L1Error("cannot read the text at column %d" % (pos + 1))
        if m.lastgroup != "space":
            out.append(Token(m.lastgroup, m.group(m.lastgroup), pos))
        pos = m.end()
    out.append(Token("end", "", len(text)))
    return out


class _Compiler:
    """Recursive descent over one L1 statement. Every object it builds is recorded, so
    the caller can attach exactly the terms and claims a statement defines."""

    def __init__(self, text: str, context: Optional[Dict[str, bytes]] = None) -> None:
        self.toks = _lex(text)
        self.i = 0
        self.context = context or {}
        self.objects: Dict[Tuple[int, bytes], Any] = {}
        self.unbound: List[str] = []
        self.schema = False          # bound variables are legal only inside a rule
        self.vars: set = set()       # variable indexes seen in the schema being read

    # ----- token helpers -------------------------------------------------------------- #

    def peek(self) -> Token:
        return self.toks[self.i]

    def fail(self, why: str) -> None:
        raise L1Error("%s at column %d" % (why, self.peek().pos + 1))

    def at(self, sym: str) -> bool:
        t = self.peek()
        return t.kind == "sym" and t.text == sym

    def accept(self, sym: str) -> bool:
        if self.at(sym):
            self.i += 1
            return True
        return False

    def expect(self, sym: str) -> None:
        if not self.accept(sym):
            self.fail("expected %r" % sym)

    def word(self, *allowed: str) -> str:
        t = self.peek()
        if t.kind != "name" or (allowed and t.text not in allowed):
            self.fail("expected %s" % (" or ".join(allowed) if allowed else "a name"))
        self.i += 1
        return t.text

    def uint(self) -> int:
        t = self.peek()
        if t.kind != "int":
            self.fail("expected an unsigned integer")
        self.i += 1
        value = int(t.text, 0)
        if value > U64:
            raise L1Error("integer does not fit in 64 bits at column %d" % (t.pos + 1))
        return value

    def hex32(self) -> bytes:
        t = self.peek()
        if t.kind != "hex":
            self.fail("expected 64 hex characters")
        self.i += 1
        return bytes.fromhex(t.text)

    def ident(self) -> bytes:
        """A 32-byte id: #<hex64>, a bare <hex64>, or a name (with or without #)."""
        marked = self.accept("#")
        t = self.peek()
        if t.kind == "hex":
            self.i += 1
            return bytes.fromhex(t.text)
        if t.kind == "name":
            if marked and len(t.text) >= 16 and _HEX_ONLY.fullmatch(t.text):
                self.fail("this looks like a cut-off id; an id is exactly 64 hex characters")
            self.i += 1
            return name_id(t.text)
        self.fail("expected #<hex64> or a name")
        raise AssertionError

    def record(self, tag: int, obj: Any) -> bytes:
        oid = hash_tagged(tag, obj)
        self.objects[(tag, oid)] = obj
        return oid

    def bound(self, key: str) -> bytes:
        value = self.context.get(key)
        if value is None:
            self.unbound.append(key)
            return ZERO32
        if not isinstance(value, bytes) or len(value) != 32:
            raise L1Error("context value %s must be 32 bytes" % key)
        return value

    # ----- terms ---------------------------------------------------------------------- #

    def term(self) -> bytes:
        t = self.peek()
        if t.kind == "int":
            return self.record(TAG_TERM, [TERM_UINT, SORT_ANY, self.uint()])
        if self.accept("@"):
            if not self.schema:
                self.fail("a bound variable is only allowed inside a rule (::)")
            index = self.uint()
            self.vars.add(index)
            return self.record(TAG_TERM, [TERM_VAR, SORT_ANY, index])
        if self.accept("%"):
            digest = self.hex32()
            self.expect(":")
            return self.record(TAG_TERM, [TERM_BYTES_COMMIT, SORT_ANY, [digest, self.uint()]])
        if self.accept("'"):
            quoted_tag = self.uint()
            if quoted_tag > 0xFF:
                self.fail("a quoted tag is one byte")
            self.expect(":")
            quoted = self.hex32()
            self.expect("@")
            self.accept("#")
            return self.record(TAG_TERM, [TERM_QUOTE, SORT_ANY, [quoted_tag, quoted, self.hex32()]])
        symbol = self.ident()
        if self.accept("("):
            return self.record(TAG_TERM, [TERM_APP, SORT_ANY, [symbol, self.args()]])
        return self.record(TAG_TERM, [TERM_ATOM, SORT_ANY, symbol])

    def args(self) -> List[bytes]:
        """Term ids up to the closing parenthesis. The opening one is already taken."""
        out: List[bytes] = []
        if self.accept(")"):
            return out
        while True:
            out.append(self.term())
            if self.accept(")"):
                return out
            self.expect(",")

    # ----- literals and claims -------------------------------------------------------- #

    def literal(self) -> List[Any]:
        if self.accept("+"):
            polarity = POL_ASSERT
        elif self.accept("-"):
            polarity = POL_DENY
        else:
            self.fail("expected + or -")
        predicate = self.ident()
        return [polarity, predicate, self.args() if self.accept("(") else []]

    def literals(self) -> List[List[Any]]:
        out = [self.literal()]
        while self.accept(","):
            out.append(self.literal())
        return out

    def claim(self, lits: List[List[Any]]) -> bytes:
        return self.record(TAG_CLAIM, sort_unique(lits, "literal"))

    def claim_ref(self) -> bytes:
        """One claim where a comma separates claims: a single literal, a parenthesised
        conjunction, or the id of a claim that already exists."""
        if self.at("#") or self.peek().kind == "hex":
            return self.ident()
        if self.accept("("):
            cid = self.claim(self.literals())
            self.expect(")")
            return cid
        return self.claim([self.literal()])

    def claim_refs(self) -> List[bytes]:
        out = [self.claim_ref()]
        while self.accept(","):
            out.append(self.claim_ref())
        return sort_unique(out, "claim")

    # ----- statements ----------------------------------------------------------------- #

    def statement(self) -> Dict[str, Any]:
        t = self.peek()
        handlers = {"|=": self.derivation, "~": self.withdrawal, "!": self.attack, "::": self.rule,
                    "?": self.world, "$": self.effect, "<": self.sync}
        if t.kind == "sym" and t.text in handlers:
            self.i += 1
            out = handlers[t.text]()
        elif t.kind == "sym" and t.text == "@" and self.toks[self.i + 1].text == "{":
            self.i += 1
            out = self.policy()
        elif t.kind == "sym" and t.text in ("+", "-", "("):
            grouped = self.accept("(")
            cid = self.claim(self.literals())
            if grouped:
                self.expect(")")
            out = self.done("assert", TAG_CLAIM, cid, [[ACT_ASSERT, [cid]]])
        else:
            tid = self.term()
            out = self.done("term", TAG_TERM, tid, [])
        if self.peek().kind != "end":
            self.fail("unexpected text after the statement")
        return out

    def done(self, kind: str, tag: Optional[int], oid: Optional[bytes], acts: List[Any], **extra: Any) -> Dict[str, Any]:
        obj = self.objects.get((tag, oid)) if tag is not None else None
        attached = [[tg, ob] for (tg, _), ob in self.objects.items()]
        attached.sort(key=lambda pair: (pair[0], cbor_encode(pair[1])))
        out = {"kind": kind, "tag": tag, "id": oid, "object": obj,
               "cbor": cbor_encode(obj) if obj is not None else None,
               "acts": acts, "objects": attached, "unbound": list(self.unbound)}
        out.update(extra)
        return out

    def derivation(self) -> Dict[str, Any]:
        conclusion = self.claim_ref()
        self.expect("<=")
        premises = [] if self.at(":") else self.claim_refs()
        self.expect(":")
        module = self.ident()
        self.expect("^")
        witness = self.ident()
        did = self.record(TAG_DERIVATION, [conclusion, premises, module, witness])
        return self.done("derivation", TAG_DERIVATION, did, [[ACT_DERIVE, [did]]])

    def withdrawal(self) -> Dict[str, Any]:
        utterance = self.ident()
        return self.done("withdrawal", None, None, [[ACT_WITHDRAW, [utterance]]], utterance=utterance)

    def attack(self) -> Dict[str, Any]:
        target = self.ident()
        self.expect("<=")
        reason = self.claim_ref()
        return self.done("attack", None, None, [[ACT_ATTACK, [target, reason]]], target=target, reason=reason)

    def rule(self) -> Dict[str, Any]:
        stratum = 0
        if self.accept("["):
            stratum = self.uint()
            self.expect("]")
        self.schema = True

        def schemas() -> Tuple[List[List[Any]], set]:
            self.vars = set()
            lits = self.literals()
            return lits, self.vars

        self.vars = set()
        head = self.literal()
        head_vars = self.vars
        positive, positive_vars = [], set()
        unless, unless_vars = [], set()
        imports: List[bytes] = []
        if self.accept("<=") and not (self.at("\\") or self.at(":") or self.peek().kind == "end"):
            positive, positive_vars = schemas()
        if self.accept("\\"):
            unless, unless_vars = schemas()
        if self.accept(":"):
            imports.append(self.ident())
            while self.accept(","):
                imports.append(self.ident())
        self.schema = False
        if not (head_vars | unless_vars) <= positive_vars:
            raise L1Error("rule is not range restricted: every variable in the head and in the "
                          "unless part must appear in a positive body literal")
        module = [stratum, head, sort_unique(positive, "body literal"),
                  sort_unique(unless, "unless literal"), sort_unique(imports, "import")]
        mid = self.record(TAG_RULE_MODULE, module)
        return self.done("rule", TAG_RULE_MODULE, mid, [[ACT_ADOPT_RULE, [mid]]])

    def world(self) -> Dict[str, Any]:
        lists: Dict[str, List[bytes]] = {"root": [], "writer": [], "assume": [], "rule": [], "checker": []}
        numbers = {"mode": 0, "vis": 0}
        self.expect("{")
        while not self.accept("}"):
            self.accept("+")
            key = self.word(*lists, *numbers)
            self.expect(":")
            if key in numbers:
                numbers[key] = self.uint()
            else:
                lists[key].append(self.claim_ref() if key == "assume" else self.ident())
            if not self.at("}"):
                self.expect(",")
        self.expect(":")
        queries = self.claim_refs()
        world = [sort_unique(lists[k], k) for k in ("root", "writer", "assume", "rule", "checker")]
        world += [numbers["mode"], numbers["vis"]]
        wid = self.record(TAG_WORLD, world)
        return self.done("world_query", TAG_WORLD, wid, [], query_claims=queries)

    def formula(self, nodes: Dict[bytes, int], table: List[List[Any]]) -> int:
        """Flatten one policy formula into the node table. Children come before parents,
        and an identical subformula is stored once."""
        name = self.word(*POLICY_NODES)
        tag = POLICY_NODES[name]
        self.expect("(")
        if name in ("AND", "OR"):
            children = [self.formula(nodes, table)]
            while self.accept(","):
                children.append(self.formula(nodes, table))
            payload: Any = sort_unique(children, "child")
        elif name == "QUORUM":
            needed = self.uint()
            members = []
            while self.accept(","):
                members.append(self.ident())
            if not 1 <= needed <= len(members):
                self.fail("a quorum needs between 1 and all of its members")
            payload = [needed, sort_unique(members, "quorum member")]
        else:
            count = {"KEY": 1, "THEORY": 1, "EXEC": 2, "ATTEST": 3}[name]
            ids = [self.ident()]
            while len(ids) < count:
                self.expect(",")
                ids.append(self.ident())
            payload = ids[0] if count == 1 else ids
        self.expect(")")
        key = cbor_encode([tag, payload])
        if key not in nodes:
            nodes[key] = len(table)
            table.append([len(table), tag, payload])
        return nodes[key]

    def policy(self) -> Dict[str, Any]:
        self.expect("{")
        nodes: Dict[bytes, int] = {}
        table: List[List[Any]] = []
        rules: List[List[Any]] = []
        while not self.accept("}"):
            self.word("act")
            self.expect(":")
            act = self.uint()
            if act > ACT_PRIVATE_READ:
                self.fail("act class is 0..7")
            self.word("scope")
            self.expect(":")
            if self.accept("*"):
                scope_tag, scope_id = SCOPES["*"], ZERO32
            else:
                scope_tag = SCOPES[self.word("pred", "claim", "right")]
                self.expect(":")
                scope_id = self.ident()
            self.expect("=>")
            rules.append([act, scope_tag, scope_id, self.formula(nodes, table)])
            if not (self.accept(";") or self.accept(",")) and not self.at("}") and self.peek().text != "act":
                self.fail("expected ';' or '}'")
        if not rules:
            self.fail("a policy needs at least one rule")
        if len(table) > MAX_POLICY_NODES:
            raise L1Error("policy has more than %d nodes" % MAX_POLICY_NODES)
        if len({(r[0], r[1], r[2]) for r in rules}) != len(rules):
            raise L1Error("two policy rules cover the same act and scope")
        pid = self.record(TAG_POLICY, [table, sort_unique(rules, "policy rule")])
        return self.done("policy", TAG_POLICY, pid, [[ACT_AMEND_POLICY, [pid]]])

    def effect(self) -> Dict[str, Any]:
        right = self.ident()
        self.expect("@")
        version = self.uint()
        self.expect("=>")
        qualifying = self.claim_ref()
        self.expect("->")
        recipient = self.ident()
        effect = [self.bound("home_root"), right, version, self.bound("world_id"), self.bound("cut"),
                  qualifying, recipient, self.bound("terms")]
        eid = self.record(TAG_EFFECT, effect)
        return self.done("effect", TAG_EFFECT, eid, [[ACT_SETTLE_EFFECT, [eid]]])

    def sync(self) -> Dict[str, Any]:
        root = self.ident()
        self.expect("@")
        return self.done("sync", None, None, [], root=root, from_seq=self.uint())


def compile_l1(text: str, context: Optional[Dict[str, bytes]] = None) -> Dict[str, Any]:
    """Compile one L1 statement to canonical v4 objects.

    Returns a dict: kind, tag, id, object, cbor, acts (as [act_class, [id, ...]]),
    objects (every [tag, object] the statement defines, sorted) and unbound (context
    fields an effect needed and did not get; they compile as 32 zero bytes).
    `context` may give home_root, world_id, cut and terms, each 32 bytes.
    """
    try:
        return _Compiler(text, context).statement()
    except CodecError as exc:
        raise L1Error(str(exc)) from None


def describe(compiled: Dict[str, Any]) -> Dict[str, Any]:
    """The JSON form of a compile result: every byte string in hex."""
    def js(v: Any) -> Any:
        if isinstance(v, (bytes, bytearray)):
            return bytes(v).hex()
        if isinstance(v, (list, tuple)):
            return [js(x) for x in v]
        return v

    out: Dict[str, Any] = {"kind": compiled["kind"]}
    if compiled["id"] is not None:
        out.update({"tag": compiled["tag"], "id": compiled["id"].hex(), "uri": ni_uri(compiled["id"]),
                    "cbor_hex": compiled["cbor"].hex(), "cbor_bytes": len(compiled["cbor"])})
    out["acts"] = js(compiled["acts"])
    out["objects"] = [{"tag": tag, "id": hash_tagged(tag, obj).hex(), "cbor_hex": cbor_encode(obj).hex()}
                      for tag, obj in compiled["objects"]]
    for key in ("query_claims", "utterance", "target", "reason", "root", "from_seq"):
        if key in compiled:
            out[key] = js(compiled[key])
    if compiled["unbound"]:
        out["unbound_context"] = compiled["unbound"]
    return out


# ===== wire frames (the request shapes this client sends) ============================= #

def frame(op: int, body: List[Any]) -> bytes:
    """E([op, [G_sem, P_wire, ...body]])."""
    raw = cbor_encode([op, [G_SEM, P_WIRE] + body])
    if len(raw) > MAX_FRAME_BYTES:
        raise CodecError("frame larger than %d bytes" % MAX_FRAME_BYTES)
    return raw


def single_writer_policy(principal: bytes) -> List[Any]:
    """One key may perform every act class on the root."""
    nodes = [[0, POLICY_NODES["KEY"], principal]]
    rules = [[act, SCOPES["*"], ZERO32, 0] for act in range(ACT_PRIVATE_READ + 1)]
    return [nodes, sort_unique(rules)]


def build_genesis(seed: bytes, private: bool = False, nonce: Optional[bytes] = None) -> Dict[str, Any]:
    """A genesis frame for a root owned by one Ed25519 key. R = H_25(charter). The
    founding key signs R itself under the authority role 0x31, domain R, epoch 0."""
    pub = public_key(seed)
    principal = principal_key_id(SUITE_ED25519, pub)
    policy = single_writer_policy(principal)
    policy_id = hash_tagged(TAG_POLICY, policy)
    charter = [NETWORK_ID, policy_id, [[SUITE_ED25519, pub]], [P_WIRE], 0, 1 if private else 0,
               nonce if nonce is not None else secrets.token_bytes(32)]
    root = hash_tagged(TAG_CHARTER, charter)
    digest = sig_digest(SIG_AUTHORITY, NETWORK_ID, G_SEM, P_WIRE, SUITE_ED25519, principal, root, 0, root)
    signatures = [[SIG_AUTHORITY, SUITE_ED25519, principal, sign(seed, digest)]]
    return {"root": root, "charter": charter, "policy": policy, "policy_id": policy_id,
            "principal": principal, "frame": frame(OP_GENESIS, [charter, policy, signatures])}


def build_commit(seed: bytes, root: bytes, writer_n: int, acts: List[Any], objects: List[Any],
                 policy_id: bytes, policy_epoch: int = 0, key_epoch: int = 0,
                 parents: Sequence[bytes] = (), required_heads: Sequence[bytes] = (),
                 world_cut: bytes = ZERO32, attach_key: bool = True) -> Dict[str, Any]:
    """Intent I, authorization manifest Z and signed bundle B for one commit.
    The writer signs Z under role 0x30 with the root as the domain. The writer's key
    object [0x23, [suite, key]] rides along, so anyone holding only this frame can check
    the signature: the key id in the signature row is the hash of that object."""
    if not 1 <= len(acts) <= MAX_ACTS_PER_INTENT:
        raise CodecError("an intent carries 1..%d acts" % MAX_ACTS_PER_INTENT)
    pub = public_key(seed)
    principal = principal_key_id(SUITE_ED25519, pub)
    key_object = [TAG_PRINCIPAL_KEY, [SUITE_ED25519, pub]]
    objects = list(objects)
    if attach_key and key_object not in objects:
        objects = sort_unique(objects + [key_object], "attached object")
    intent = [NETWORK_ID, root, principal, writer_n, sort_unique(list(parents)), acts, policy_id,
              policy_epoch, key_epoch, sort_unique(list(required_heads)), world_cut, P_WIRE]
    intent_id = hash_tagged(TAG_INTENT, intent)
    manifest = [intent_id, [], [], [principal]]
    manifest_id = hash_tagged(TAG_AUTH_MANIFEST, manifest)
    digest = sig_digest(SIG_WRITER, NETWORK_ID, G_SEM, P_WIRE, SUITE_ED25519, principal, root, key_epoch,
                        manifest_id)
    commitments = sort_unique([hash_tagged(tag, obj) for tag, obj in objects])
    bundle = [manifest_id, [[SIG_WRITER, SUITE_ED25519, principal, sign(seed, digest)]], commitments]
    utterances = [hash_tagged(TAG_UTTERANCE, [root, intent_id, k, principal]) for k in range(len(acts))]
    return {"intent": intent, "intent_id": intent_id, "manifest_id": manifest_id, "bundle": bundle,
            "bundle_id": hash_tagged(TAG_BUNDLE, bundle), "utterances": utterances,
            "frame": frame(OP_COMMIT, [intent, manifest, bundle, objects])}


def world_objects(compiled: Dict[str, Any]) -> List[Any]:
    """The term and claim preimages a compiled world query defines, as [tag, object].
    The service needs them to evaluate an assumption or a query nobody has asserted."""
    return [[tag, obj] for tag, obj in compiled["objects"] if tag in (TAG_TERM, TAG_CLAIM)]


def build_world_query(world: List[Any], claim_ids: List[bytes], cut: bytes = ZERO32,
                      fuel: int = MAX_FUEL_PER_QUERY, cursor: bytes = b"",
                      objects: Optional[List[Any]] = None, read_auth: Optional[List[Any]] = None) -> bytes:
    """[world, cut, claim_ids, fuel, cursor] and, when the reader brings preimages,
    [read_auth, objects] after them. read_auth is empty for public roots."""
    body: List[Any] = [world, cut, claim_ids, fuel, cursor]
    if objects or read_auth:
        body += [read_auth or [], objects or []]
    return frame(OP_QUERY_WORLD, body)


def build_sync(root: bytes, from_seq: int, limit: int = 32, read_auth: Optional[List[Any]] = None) -> bytes:
    return frame(OP_SYNC, [root, from_seq, limit] + ([read_auth] if read_auth else []))


def private_read(args: argparse.Namespace, http: "Http", entry: Dict[str, Any],
                 root: bytes, op: int) -> Optional[List[Any]]:
    """Single-writer private read at the most recent signed head known to this owner.
    Do not send this authorization to a URL taken from a query or a different origin.
    Older standalone installs recorded only writer_n, equal to height on these roots.
    """
    if not getattr(args, "private", False):
        return None
    if entry.get("private") is not True or entry.get("origin") != http.origin:
        raise RunError("--private needs a locally owned private root on its original origin")
    url = urllib.parse.urlsplit(http.origin)
    if url.username or url.password or (url.scheme != "https" and url.hostname not in ("localhost", "127.0.0.1", "::1")):
        raise RunError("private reads require HTTPS or a loopback origin")
    height = entry.get("height", entry.get("writer_n"))
    if type(height) is not int or height < 0 or op not in (OP_QUERY_WORLD, OP_SYNC):
        raise RunError("no verified private head is available")
    seed = load_seed(args)
    kid = principal_key_id(SUITE_ED25519, public_key(seed))
    policy = hash_tagged(TAG_POLICY, single_writer_policy(kid)).hex()
    if policy != entry.get("policy_id"):
        raise RunError("the selected key does not own this single-writer private root")
    payload = hashlib.sha256(b"read" + cbor_encode([op, root, height])).digest()
    digest = sig_digest(SIG_WRITER, NETWORK_ID, G_SEM, P_WIRE, SUITE_ED25519, kid, root,
                        entry.get("policy_epoch", 0), payload)
    return [SUITE_ED25519, kid, height, sign(seed, digest)]


# ===== verification =================================================================== #

def _need(ok: Any, why: str) -> None:
    if not ok:
        raise VerifyError(why)


def _raw32(x: Any, what: str) -> bytes:
    if isinstance(x, str):
        try:
            x = bytes.fromhex(x)
        except ValueError:
            raise VerifyError("%s is not hex" % what) from None
    _need(isinstance(x, (bytes, bytearray)) and len(x) == 32, "%s must be 32 bytes" % what)
    return bytes(x)


def _service_digest(body: List[Any], pub: bytes) -> bytes:
    return sig_digest(SIG_SERVICE_BINDING, NETWORK_ID, G_SEM, P_WIRE, SUITE_ED25519,
                      principal_key_id(SUITE_ED25519, pub), ZERO32, 0,
                      hash_tagged(SIG_SERVICE_BINDING, body))


def verify_receipt(receipt: Any, origin_pub: bytes, root: Optional[bytes] = None,
                   seq: Optional[int] = None, bundle_id: Optional[bytes] = None) -> Dict[str, Any]:
    """Check a receipt [R, i, G_sem, P_wire, B, L, S, M, A, checkpoint_root, policy_epoch, sig]:
    field widths, both frozen digests, S == H_2d([M, A]) and the origin's signature."""
    _need(isinstance(receipt, list) and len(receipt) == 12, "receipt must have 12 fields")
    r, i, g_sem, p_wire, b, l, s, m, a, checkpoint, epoch, sig = receipt
    for value in (r, g_sem, p_wire, b, l, s, m, a, checkpoint):
        _need(isinstance(value, bytes) and len(value) == 32, "receipt digests must be 32 bytes")
    _need(isinstance(i, int) and isinstance(epoch, int), "receipt counters must be integers")
    _need(isinstance(sig, bytes) and len(sig) == 64, "receipt signature must be 64 bytes")
    _need(g_sem == G_SEM and p_wire == P_WIRE, "receipt is for another G_sem or P_wire")
    _need(root is None or r == root, "receipt is for another root")
    _need(seq is None or i == seq, "receipt is for another sequence number")
    _need(bundle_id is None or b == bundle_id, "receipt is for another bundle")
    _need(s == hash_tagged(TAG_STATE_ROOT, [m, a]), "state root S is not H_2d([M, A])")
    digest = sig_digest(SIG_RECEIPT, NETWORK_ID, G_SEM, P_WIRE, SUITE_ED25519,
                        principal_key_id(SUITE_ED25519, origin_pub), r, epoch,
                        hash_tagged(SIG_RECEIPT, receipt[:11]))
    _need(signature_ok(origin_pub, sig, digest), "receipt signature does not verify")
    return {"root": r.hex(), "seq": i, "bundle": b.hex(), "log_root": l.hex(), "state_root": s.hex(),
            "map_root": m.hex(), "authority_root": a.hex(), "checkpoint_root": checkpoint.hex(),
            "policy_epoch": epoch}


def verify_attestation(doc: Any, nonce_hex: str, gate_sha256: str,
                       origin_pub: Optional[Any] = None) -> Dict[str, Any]:
    """Check a software attestation: [4, mode, g, release_manifest, G_sem, P_wire, nonce,
    origin_pub, sig]. `doc` is the service's JSON object, the CBOR bytes, or their hex."""
    nonce, gate = _raw32(nonce_hex, "nonce"), _raw32(gate_sha256, "gate hash")
    said: Dict[str, Any] = {}
    raw = doc
    if isinstance(doc, dict):
        said, raw = doc, doc.get("attestation_cbor_hex")
        _need(isinstance(raw, str), "attestation_cbor_hex is missing")
    if isinstance(raw, str):
        try:
            raw = bytes.fromhex(raw)
        except ValueError:
            raise VerifyError("attestation is not hex") from None
    try:
        fields = cbor_decode(raw)
    except CodecError:
        raise VerifyError("attestation is not canonical frozen CBOR") from None
    _need(isinstance(fields, list) and len(fields) == 9, "attestation must have 9 fields")
    version, mode, g, manifest, g_sem, p_wire, got_nonce, pub, sig = fields
    _need(version == PROTOCOL_VERSION, "protocol version is not 4")
    _need(mode == SOFTWARE_MODE, "mode is not software-boundary")
    _need(all(isinstance(x, bytes) and len(x) == 32 for x in (g, manifest, g_sem, p_wire, got_nonce, pub)),
          "attestation digests must be 32 bytes")
    _need(isinstance(sig, bytes) and len(sig) == 64, "attestation signature must be 64 bytes")
    _need(g == gate, "gate hash g does not match")
    _need(g_sem == G_SEM and p_wire == P_WIRE, "attestation is for another G_sem or P_wire")
    _need(got_nonce == nonce, "nonce does not match (stale or replayed document)")
    _need(origin_pub is None or pub == _raw32(origin_pub, "origin key"), "origin key does not match")
    _need(signature_ok(pub, sig, _service_digest(fields[:8], pub)), "origin signature does not verify")
    signed = {"attestation_mode": mode.decode("ascii"), "gate_sha256": g.hex(),
              "release_manifest_sha256": manifest.hex(), "nonce": got_nonce.hex(),
              "origin_pub": pub.hex(), "signature": sig.hex()}
    for key, value in signed.items():
        _need(key not in said or str(said[key]).lower() == value, "JSON field %s disagrees with the signed bytes" % key)
    _need(said.get("hardware_attested") in (None, False), "a software attestation claims hardware")
    return {**signed, "verified": True, "hardware_attested": False, "origin_key_pinned": origin_pub is not None}


def verify_origin(descriptor: bytes) -> Dict[str, Any]:
    """Check a signed origin descriptor: [4, G_sem, P_wire, g, mode, origin_pub,
    checkpoint_root, sig]. The key vouches for itself; pin it out of band."""
    try:
        fields = cbor_decode(descriptor)
    except CodecError:
        raise VerifyError("origin descriptor is not canonical frozen CBOR") from None
    _need(isinstance(fields, list) and len(fields) == 8, "origin descriptor must have 8 fields")
    version, g_sem, p_wire, g, mode, pub, checkpoint, sig = fields
    _need(version == PROTOCOL_VERSION, "protocol version is not 4")
    _need(g_sem == G_SEM and p_wire == P_WIRE, "origin serves another G_sem or P_wire")
    _need(all(isinstance(x, bytes) and len(x) == 32 for x in (g, pub, checkpoint)), "descriptor digests must be 32 bytes")
    _need(isinstance(mode, bytes) and isinstance(sig, bytes) and len(sig) == 64, "descriptor field types")
    _need(signature_ok(pub, sig, _service_digest(fields[:7], pub)), "origin signature does not verify")
    return {"gate_sha256": g.hex(), "attestation_mode": mode.decode("ascii", "replace"),
            "hardware_attested": False if mode == SOFTWARE_MODE else None,
            "origin_pub": pub.hex(), "checkpoint_root": checkpoint.hex(), "verified": True}


# ----- the append-only log (RFC 9162 hashing) ----------------------------------------- #

def leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def push_leaf(peaks: List[Tuple[int, bytes]], h: bytes) -> None:
    """Append one leaf hash to a tree kept as its perfect subtrees, left to right."""
    peaks.append((0, h))
    while len(peaks) > 1 and peaks[-1][0] == peaks[-2][0]:
        height, right = peaks.pop()
        _, left = peaks.pop()
        peaks.append((height + 1, node_hash(left, right)))


def fold_peaks(peaks: List[Tuple[int, bytes]]) -> bytes:
    """The Merkle tree head of the leaves pushed so far."""
    _need(peaks, "an empty log has no root")
    acc = peaks[-1][1]
    for _, left in reversed(peaks[:-1]):
        acc = node_hash(left, acc)
    return acc


def merkle_root(leaf_hashes: Sequence[bytes]) -> bytes:
    peaks: List[Tuple[int, bytes]] = []
    for h in leaf_hashes:
        push_leaf(peaks, h)
    return fold_peaks(peaks)


def checkpoint_root(header: List[Any], entries: Sequence[List[Any]]) -> bytes:
    """The public directory root: the tree head over H_2e(header), then H_2f(entry) for
    each entry [R, height, L, S, policy_epoch] in order of R."""
    data = [hash_tagged(TAG_DIR_HEADER, header)] + [hash_tagged(TAG_DIR_ENTRY, e) for e in entries]
    return merkle_root([leaf_hash(d) for d in data])


def root_from_inclusion(h: bytes, index: int, size: int, path: Sequence[bytes]) -> bytes:
    """The tree head implied by an RFC 9162 audit path for leaf `index` of `size`."""
    _need(0 <= index < size, "leaf index outside the tree")
    fn, sn, acc = index, size - 1, h
    for sibling in path:
        _need(sn != 0, "inclusion proof is too long")
        if fn & 1 or fn == sn:
            acc = node_hash(sibling, acc)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            acc = node_hash(acc, sibling)
        fn >>= 1
        sn >>= 1
    _need(sn == 0, "inclusion proof is too short")
    return acc


def ed25519_keys(objects: Any) -> Dict[bytes, bytes]:
    """{key id: raw key} for every [0x23, [suite 1, key32]] among attached objects. The
    key id is H_23([suite, key]), so the bytes prove themselves."""
    out: Dict[bytes, bytes] = {}
    for obj in objects if isinstance(objects, list) else []:
        if (isinstance(obj, list) and len(obj) == 2 and obj[0] == TAG_PRINCIPAL_KEY and isinstance(obj[1], list)
                and len(obj[1]) == 2 and obj[1][0] == SUITE_ED25519 and isinstance(obj[1][1], bytes) and len(obj[1][1]) == 32):
            out[principal_key_id(SUITE_ED25519, obj[1][1])] = obj[1][1]
    return out


def _tagged(objects: Any, tag: int, i: int, what: str) -> Any:
    hits = [o[1] for o in objects if isinstance(o, list) and len(o) == 2 and o[0] == tag]
    _need(len(hits) == 1, "row %d must carry exactly one %s" % (i, what))
    return hits[0]


def verify_bundle(root: bytes, i: int, bundle: Any, objects: Any, mirror: Dict[str, Any], report: Dict[str, Any]) -> None:
    """Check what row i's bundle says against its own attached objects and signatures.

    Row 0: the charter hashes to R, the policy is the one the charter names, the bundle
    commits to both, and every founding signature is by a charter principal over R.
    Row i >= 1: the intent is for R, Z[0] = H_26(intent), B[0] = H_29(Z), the bundle
    commits to exactly the attached objects, the writer named in the intent signed B[0]
    under role 0x30, every other signature verifies, and the writer's counter is the
    next one. `mirror` holds what earlier rows established: keys, counters, network."""
    _need(isinstance(bundle, list) and len(bundle) == 3 and isinstance(objects, list), "row %d: malformed bundle" % i)
    _need(all(isinstance(o, list) and len(o) == 2 and isinstance(o[0], int) for o in objects), "row %d: malformed objects" % i)
    rows = bundle[1]
    _need(isinstance(rows, list) and 1 <= len(rows) <= MAX_SIGS_PER_BUNDLE, "row %d: a bundle carries 1..16 signatures" % i)
    keys, complete = mirror["keys"], mirror["keys_complete"]
    if i == 0:
        charter, policy = _tagged(objects, TAG_CHARTER, i, "charter"), _tagged(objects, TAG_POLICY, i, "policy")
        _need(isinstance(charter, list) and len(charter) == 7 and isinstance(charter[2], list), "malformed charter")
        _need(hash_tagged(TAG_CHARTER, charter) == root and bundle[0] == root, "the charter does not hash to R")
        _need(hash_tagged(TAG_POLICY, policy) == charter[1], "the policy is not the one the charter names")
        _need(bundle[2] == sorted([root, charter[1]]), "the genesis bundle does not commit to charter and policy")
        mirror["network"] = charter[0]
        keys.update(ed25519_keys([[TAG_PRINCIPAL_KEY, k] for k in charter[2]]))
        mirror["keys_complete"] = complete = True
        epoch, payload, pepoch, reports, writer = 0, root, 0, [], None
    else:
        intent, manifest = _tagged(objects, TAG_INTENT, i, "intent"), _tagged(objects, TAG_AUTH_MANIFEST, i, "manifest")
        rest = [o for o in objects if o[0] not in (TAG_INTENT, TAG_AUTH_MANIFEST)]
        _need(isinstance(intent, list) and len(intent) == 12 and isinstance(manifest, list) and len(manifest) == 4,
              "row %d: malformed intent or manifest" % i)
        _need(intent[1] == root and intent[11] == P_WIRE, "row %d: the intent is for another root or wire profile" % i)
        _need(manifest[0] == hash_tagged(TAG_INTENT, intent), "row %d: the manifest is for another intent" % i)
        _need(bundle[0] == hash_tagged(TAG_AUTH_MANIFEST, manifest), "row %d: the bundle is for another manifest" % i)
        report["intent_digests"] += 1
        _need(bundle[2] == sorted({hash_tagged(t, o) for t, o in rest}), "row %d: the bundle does not commit to its objects" % i)
        report["object_commitments"] += 1
        keys.update(ed25519_keys(rest))
        if mirror.get("network") is None:
            mirror["network"] = intent[0]
        _need(intent[0] == mirror["network"], "row %d: the intent is for another network" % i)
        epoch, payload, pepoch, writer = intent[8], bundle[0], intent[7], intent[2]
        reports = [hash_tagged(TAG_REPORT, o) for t, o in rest if t == TAG_REPORT]
    verified = set()
    for row in rows:
        _need(isinstance(row, list) and len(row) == 4 and isinstance(row[2], bytes) and isinstance(row[3], bytes),
              "row %d: malformed signature entry" % i)
        role, suite, key_id, sig = row
        _need(role in ((SIG_WRITER, SIG_AUTHORITY) if i == 0 else (SIG_WRITER, SIG_AUTHORITY, SIG_OBSERVER)),
              "row %d: unexpected signature role" % i)
        key = keys.get(key_id) if suite == SUITE_ED25519 else None
        if key is None and not complete:
            report["bundle_signatures_skipped"] += 1     # started after row 0: this key was never shown
            continue
        _need(key is not None, "row %d: a signature is by a key the log never introduced" % i)
        at, digests = (pepoch, reports) if role == SIG_OBSERVER else (epoch, [payload])
        _need(any(signature_ok(key, sig, sig_digest(role, mirror["network"], G_SEM, P_WIRE, suite, key_id, root, at, d))
                  for d in digests), "row %d: a bundle signature does not verify" % i)
        verified.add((role, key_id))
    if i == 0:
        _need(verified or not complete, "row 0: no founding signature verifies")
        report["founder_signatures"] += len(verified)
        return
    if (SIG_WRITER, writer) in verified:
        report["writer_signatures"] += 1
        report["other_bundle_signatures"] += len(verified) - 1
    else:
        _need(not complete, "row %d: the writer named in the intent did not sign the bundle" % i)
        report["other_bundle_signatures"] += len(verified)
    counters = mirror["counters"]
    if counters is not None:
        _need(intent[3] == counters.get(writer, 0), "row %d: the writer's counter is not the next one" % i)
        counters[writer] = intent[3] + 1
        report["writer_counters"] += 1


def mirror_verify(root: bytes, rows: Sequence[Sequence[Any]], origin_pub: bytes,
                  state: Optional[Dict[str, Any]] = None, keys: Optional[Dict[bytes, bytes]] = None) -> Dict[str, Any]:
    """Check a contiguous run of sync rows [i, B, bundle_cbor, objects_cbor, receipt_cbor,
    proof] for one root, offline.

    For every row: the receipt's fields, its binding to (R, i, B), S == H_2d([M, A]) and
    the origin's signature; B == SHA-256(0x2a || bundle_cbor); the bundle against its own
    objects and signatures (see verify_bundle). Once the previous row is known, the log
    leaf E([R, i, G_sem, P_wire, B, S_prev, S, A_prev, A, L_prev]) is rebuilt. From genesis
    the tree head L_i is recomputed from all leaves; otherwise the row's inclusion proof
    must lead from that leaf to L_i. At i = 0 the three previous values are 32 zero bytes.
    Not checked, and listed in the report: policy evaluation and the state tree.

    `state` is the value returned by an earlier call (to continue), or None. `keys` may
    seed the signer keys when a run starts after row 0. Returns {"state": ..., "report":
    ...}. Raises VerifyError at the first failed check.
    """
    report = {"rows": 0, "receipt_signatures": 0, "state_root_structure": 0, "bundle_hashes": 0,
              "founder_signatures": 0, "intent_digests": 0, "object_commitments": 0, "writer_signatures": 0,
              "other_bundle_signatures": 0, "writer_counters": 0, "bundle_signatures_skipped": 0,
              "leaves_rebuilt": 0, "log_roots_recomputed": 0, "inclusion_proofs": 0,
              "anchored_at_genesis": False, "not_checked": ["policy evaluation", "state tree replay"]}
    expect = state["next"] if state else None
    previous = (state["S"], state["A"], state["L"]) if state else None
    peaks = list(state["peaks"]) if state and state.get("peaks") is not None else None
    mirror = {"keys": dict(state["keys"]) if state else dict(keys or {}),
              "keys_complete": bool(state["keys_complete"]) if state else keys is not None,
              "counters": (dict(state["counters"]) if state["counters"] is not None else None) if state else None,
              "network": state["network"] if state else None}
    for row in rows:
        _need(isinstance(row, (list, tuple)) and len(row) == 6, "a sync row has 6 fields")
        i, bundle_id, bundle_cbor, objects_cbor, receipt_cbor, proof = row
        _need(isinstance(i, int) and not isinstance(i, bool), "row sequence must be an integer")
        if expect is None:
            expect = i
            if i == 0:
                previous, peaks, mirror["counters"] = (ZERO32, ZERO32, ZERO32), [], {}
        _need(i == expect, "rows are not contiguous at sequence %d" % expect)
        try:
            receipt = cbor_decode(receipt_cbor)
            bundle = cbor_decode(bundle_cbor)
            objects = cbor_decode(objects_cbor)
        except CodecError:
            raise VerifyError("row %d carries bytes that are not canonical CBOR" % i) from None
        verify_receipt(receipt, origin_pub, root=root, seq=i, bundle_id=bundle_id)
        report["receipt_signatures"] += 1
        report["state_root_structure"] += 1
        _need(hashlib.sha256(bytes([TAG_BUNDLE]) + bundle_cbor).digest() == bundle_id,
              "bundle bytes of row %d do not hash to B" % i)
        report["bundle_hashes"] += 1
        verify_bundle(root, i, bundle, objects, mirror, report)
        log_root, state_root, authority = receipt[5], receipt[6], receipt[8]
        if previous is not None:
            leaf = cbor_encode([root, i, G_SEM, P_WIRE, bundle_id, previous[0], state_root,
                                previous[1], authority, previous[2]])
            h = leaf_hash(leaf)
            report["leaves_rebuilt"] += 1
            if peaks is not None:
                push_leaf(peaks, h)
                _need(fold_peaks(peaks) == log_root, "log root L of row %d does not match the rebuilt tree" % i)
                report["log_roots_recomputed"] += 1
            if peaks is None or proof or i == 0:
                _need(all(isinstance(p, bytes) and len(p) == 32 for p in proof), "proof hashes must be 32 bytes")
                _need(root_from_inclusion(h, i, i + 1, proof) == log_root,
                      "inclusion proof of row %d does not lead to L" % i)
                report["inclusion_proofs"] += 1
        previous, expect = (state_root, authority, log_root), i + 1
        report["rows"] += 1
    report["anchored_at_genesis"] = peaks is not None
    if report["bundle_signatures_skipped"]:
        report["not_checked"] = ["bundle signatures by keys shown before the first row read"] + report["not_checked"]
    new_state = None
    if previous is not None and expect is not None:
        new_state = {"next": expect, "S": previous[0], "A": previous[1], "L": previous[2], "peaks": peaks,
                     "keys": mirror["keys"], "keys_complete": mirror["keys_complete"],
                     "counters": mirror["counters"], "network": mirror["network"]}
    return {"state": new_state, "report": report}


# ===== transport and local state ====================================================== #

class Http:
    """Plain HTTPS to one origin. `get` and `post` return (status, headers, body)."""

    def __init__(self, origin: str, timeout: float = 20.0) -> None:
        if not re.fullmatch(r"https?://[^\s/?#]+", origin.rstrip("/")):
            raise RunError("origin must look like https://host")
        self.origin, self.timeout = origin.rstrip("/"), timeout

    def _send(self, req: urllib.request.Request) -> Tuple[int, Dict[str, str], bytes]:
        req.add_header("User-Agent", USER_AGENT)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:   # noqa: S310  scheme checked above
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(4 * MAX_FRAME_BYTES)
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(4 * MAX_FRAME_BYTES)

    def get(self, path: str) -> Tuple[int, Dict[str, str], bytes]:
        return self._send(urllib.request.Request(self.origin + path, method="GET"))

    def post(self, path: str, body: bytes) -> Tuple[int, Dict[str, str], bytes]:
        req = urllib.request.Request(self.origin + path, data=body, method="POST")
        req.add_header("Content-Type", "application/cbor")
        req.add_header("Accept", "application/cbor")
        return self._send(req)


def home_dir(args: argparse.Namespace) -> Path:
    return Path(args.home or os.environ.get("NI_AGENT_HOME") or Path.home() / ".ni-agent-v4")


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(str(tmp), str(path))


def load_state(home: Path) -> Dict[str, Any]:
    try:
        return json.loads((home / "state.json").read_text())
    except (OSError, ValueError):
        return {"roots": {}}


def save_state(home: Path, state: Dict[str, Any]) -> None:
    _write_private(home / "state.json", json.dumps(state, indent=2, sort_keys=True))


@contextlib.contextmanager
def state_lock(home: Path):
    """Serialize local CLI operations on one writer's counter and cached mirror."""
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(home / "writer.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    with os.fdopen(fd, "r+b") as f:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        yield


def load_seed(args: argparse.Namespace, create: bool = False) -> bytes:
    path = Path(args.key) if getattr(args, "key", None) else home_dir(args) / "key"
    if not path.exists():
        if not create:
            raise RunError("no key at %s; run keygen first" % path)
        _write_private(path, secrets.token_bytes(32).hex() + "\n")
    text = path.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise RunError("key file %s must hold 64 hex characters" % path)
    return bytes.fromhex(text)


def _json_body(status: int, headers: Dict[str, str], body: bytes, what: str) -> Dict[str, Any]:
    if status != 200:
        raise RunError("%s answered HTTP %d" % (what, status))
    try:
        out = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise RunError("%s did not answer JSON" % what)
    if not isinstance(out, dict):
        raise RunError("%s did not answer a JSON object" % what)
    return out


def _signed_bytes(reply: Tuple[int, Dict[str, str], bytes], what: str, hex_key: str, rebuild: Any) -> bytes:
    """The signed canonical CBOR of a descriptor, however the server chose to send it:
    as the bare bytes, as JSON carrying them in hex under `hex_key`, or as JSON fields
    from which `rebuild` puts the same array together again. Only the signed bytes are
    ever trusted; the signature check that follows decides."""
    status, headers, body = reply
    if status != 200:
        raise RunError("%s answered HTTP %d" % (what, status))
    if "json" not in headers.get("content-type", "") and body[:1] != b"{":
        return body
    said = _json_body(status, headers, body, what)
    try:
        if isinstance(said.get(hex_key), str):
            return bytes.fromhex(said[hex_key])
        return cbor_encode(rebuild(said))
    except (KeyError, TypeError, ValueError):
        raise VerifyError("%s has neither the signed bytes nor the fields to rebuild them" % what) from None


def _origin_fields(said: Dict[str, Any]) -> List[Any]:
    return [PROTOCOL_VERSION, bytes.fromhex(said["g_sem"]), bytes.fromhex(said["p_wire"]),
            bytes.fromhex(said.get("g") or said["gate_sha256"]), said["attestation_mode"].encode("ascii"),
            bytes.fromhex(said["origin_pub"]), bytes.fromhex(said["checkpoint_root"]), bytes.fromhex(said["signature"])]


def _attestation_fields(said: Dict[str, Any]) -> List[Any]:
    return [PROTOCOL_VERSION, said["attestation_mode"].encode("ascii"),
            bytes.fromhex(said.get("g") or said["gate_sha256"]),
            bytes.fromhex(said.get("release_manifest_sha256") or said["release_manifest"]),
            bytes.fromhex(said["g_sem"]), bytes.fromhex(said["p_wire"]), bytes.fromhex(said["nonce"]),
            bytes.fromhex(said["origin_pub"]), bytes.fromhex(said["signature"])]


def fetch_origin(http: Http) -> Dict[str, Any]:
    """The origin descriptor, verified. The server's default form is canonical CBOR."""
    reply = http.get("/.well-known/ni/v4/origin")
    return verify_origin(_signed_bytes(reply, "origin descriptor", "descriptor_cbor_hex", _origin_fields))


def origin_key(args: argparse.Namespace, http: Http, state: Dict[str, Any]) -> bytes:
    """The origin's receipt key: --origin-pub, else the pinned one, else the one the
    origin presents now (trust on first use, then pinned in the local state)."""
    if getattr(args, "origin_pub", None):
        return _raw32(args.origin_pub, "--origin-pub")
    pins = state.setdefault("origins", {})
    if http.origin not in pins:
        pins[http.origin] = fetch_origin(http)["origin_pub"]
    return bytes.fromhex(pins[http.origin])


def read_answer(status: int, body: bytes) -> List[Any]:
    try:
        answer = cbor_decode(body)
    except CodecError:
        raise RunError("the service answered HTTP %d with bytes that are not canonical CBOR" % status)
    if not isinstance(answer, list) or not answer or not isinstance(answer[0], int):
        raise RunError("the service answer has no tag")
    return answer


def refusal(answer: List[Any]) -> Dict[str, Any]:
    code = answer[1] if len(answer) > 1 and isinstance(answer[1], int) else 0
    return {"ok": False, "error_code": code, "error": ERROR_NAMES.get(code, "UNKNOWN")}


# ===== commands ======================================================================= #

def cmd_keygen(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    path = Path(args.out) if args.out else home_dir(args) / "key"
    if path.exists() and not args.force:
        raise RunError("%s already exists; pass --force to replace it" % path)
    seed = secrets.token_bytes(32)
    _write_private(path, seed.hex() + "\n")
    pub = public_key(seed)
    return 0, {"ok": True, "key_file": str(path), "public_key": pub.hex(),
               "principal_id": principal_key_id(SUITE_ED25519, pub).hex(), "suite": SUITE_ED25519}


def cmd_compile(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    context = {k: _raw32(v, "--" + k) for k, v in (("home_root", args.root), ("world_id", args.world),
                                                   ("cut", args.cut), ("terms", args.terms)) if v}
    out = describe(compile_l1(args.expression, context))
    out.update({"ok": True, "g_sem_uri": G_SEM_URI, "p_wire_uri": P_WIRE_URI})
    return 0, out


def cmd_verify_attestation(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    text = (sys.stdin.read() if args.file == "-" else Path(args.file).read_text()).strip()
    doc: Any = json.loads(text) if text.startswith("{") else text
    out = verify_attestation(doc, args.nonce, args.gate_sha256, args.origin_pub)
    out["ok"] = True
    return 0, out


def cmd_origin(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    out = fetch_origin(Http(args.origin))
    out.update({"ok": True, "origin": args.origin, "g_sem_uri": G_SEM_URI, "p_wire_uri": P_WIRE_URI})
    return 0, out


def cmd_verify_gate(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    http = Http(args.origin)
    status, headers, source = http.get("/.well-known/ni/v4/gate")
    if status != 200:
        raise RunError("gate source answered HTTP %d" % status)
    g = hashlib.sha256(source).hexdigest()
    checks = {"header_matches_source": headers.get("x-gate-sha256", "").lower() == g}
    if args.expect_g:
        checks["matches_expected_g"] = args.expect_g.lower() == g
    origin = fetch_origin(http)
    checks["origin_descriptor_binds_g"] = origin["gate_sha256"] == g
    nonce = secrets.token_hex(32)
    doc = _signed_bytes(http.get("/.well-known/ni/v4/attestation?nonce=%s" % nonce), "attestation",
                        "attestation_cbor_hex", _attestation_fields)
    attestation = verify_attestation(doc, nonce, g, origin["origin_pub"])
    checks["attestation_signed_for_fresh_nonce"] = True
    ok = all(checks.values())
    return (0 if ok else 1), {
        "ok": ok, "origin": args.origin, "gate_sha256": g, "gate_bytes": len(source), "checks": checks,
        "attestation_mode": attestation["attestation_mode"], "hardware_attested": False,
        "origin_pub": origin["origin_pub"], "release_manifest_sha256": attestation["release_manifest_sha256"],
        "meaning": "The published gate source hashes to g and the origin key signed g for a nonce "
                   "chosen in this run. This is a software attestation, not a hardware measurement.",
    }


def cmd_genesis(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    home, http = home_dir(args), Http(args.origin)
    state = load_state(home)
    seed = load_seed(args, create=True)
    built = build_genesis(seed, private=args.private)
    answer = read_answer(*http.post("/v4/ni", built["frame"])[::2])
    if answer[0] != RESP_RECEIPT:
        return 1, refusal(answer)
    receipt = verify_receipt(answer[1], origin_key(args, http, state), root=built["root"])
    state["roots"][built["root"].hex()] = {
        "origin": http.origin, "private": bool(args.private), "policy_id": built["policy_id"].hex(),
        "height": receipt["seq"],
        "policy_epoch": receipt["policy_epoch"], "key_epoch": 0, "writer_n": 0, "parents": [],
    }
    state["default_root"] = built["root"].hex()
    save_state(home, state)
    return 0, {"ok": True, "root": built["root"].hex(), "root_uri": ni_uri(built["root"]),
               "visibility": "private" if args.private else "public",
               "principal_id": built["principal"].hex(), "receipt": receipt, "receipt_verified": True}


def _root_entry(args: argparse.Namespace, state: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    root_hex = (args.root or state.get("default_root") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", root_hex):
        raise RunError("no root: run genesis first or pass --root <hex64>")
    return root_hex, state["roots"].get(root_hex, {})


def compile_batch(text: str, context: Optional[Dict[str, bytes]] = None) -> Dict[str, Any]:
    """Compile one act per nonblank line, retaining source order and shared objects."""
    objects: Dict[bytes, Any] = {}
    acts, lines = [], []
    seen = set()
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(acts) == MAX_ACTS_PER_INTENT:
            raise L1Error("a batch holds at most %d acts" % MAX_ACTS_PER_INTENT)
        try:
            item = compile_l1(line, context)
        except L1Error as exc:
            raise L1Error("line %d: %s" % (number, exc)) from exc
        if len(item["acts"]) != 1 or item["unbound"]:
            raise L1Error("line %d needs one fully bound act" % number)
        act = item["acts"][0]
        key = cbor_encode(act)
        if key in seen:
            raise L1Error("duplicate act on line %d" % number)
        seen.add(key)
        acts.append(act)
        lines.append(number)
        for obj in item["objects"]:
            objects[cbor_encode(obj)] = obj
    if not acts:
        raise L1Error("the batch is empty")
    return {"kind": "batch", "id": None, "acts": acts, "objects": sort_unique(list(objects.values())),
            "unbound": [], "lines": lines}


def cmd_verify_submission(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    """Verify one saved commit and receipt against two caller-supplied trust anchors."""
    root, pub = _raw32(args.root, "--root"), _raw32(args.origin_pub, "--origin-pub")
    try:
        data = json.loads(Path(args.file).read_text())
        op, packet = cbor_decode(bytes.fromhex(data["commit_cbor_hex"]))
        receipt = cbor_decode(bytes.fromhex(data["receipt_cbor_hex"]))
        sem, wire, intent, manifest, bundle, attached = packet
        _need(op == OP_COMMIT and [sem, wire] == [G_SEM, P_WIRE], "wrong operation or profile")
        summary = verify_receipt(receipt, pub, root=root, bundle_id=hash_tagged(TAG_BUNDLE, bundle))
        _need(summary["seq"] > 0, "expected a post-genesis commit")
        objects = attached + [[TAG_INTENT, intent], [TAG_AUTH_MANIFEST, manifest]]
        report = collections.Counter()
        mirror = {"keys": {}, "keys_complete": True, "network": NETWORK_ID, "counters": None}
        verify_bundle(root, summary["seq"], bundle, objects, mirror, report)
        _need(report["writer_signatures"] == 1, "missing writer signature")
        _need(isinstance(intent[5], list) and 1 <= len(intent[5]) <= MAX_ACTS_PER_INTENT,
              "invalid act count")
        iid = hash_tagged(TAG_INTENT, intent)
        utterances = [hash_tagged(TAG_UTTERANCE, [root, iid, k, intent[2]]).hex() for k in range(len(intent[5]))]
        if args.batch:
            expected = compile_batch(Path(args.batch).read_text(), {"home_root": root})
            _need(intent[5] == expected["acts"] and
                  [o for o in attached if o[0] != TAG_PRINCIPAL_KEY] == expected["objects"],
                  "the saved submission and expected batch differ")
        return 0, {"ok": True, "receipt": summary, "verified": True, "writer": intent[2].hex(),
                   "intent": iid.hex(), "utterances": utterances, "acts": len(utterances),
                   "matched_batch": bool(args.batch), "scope": "commit and receipt only, no log or policy replay"}
    except VerifyError:
        raise
    except (ValueError, KeyError, IndexError, TypeError, CodecError) as exc:
        raise VerifyError("invalid submission evidence") from exc


def cmd_submit(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    home, http = home_dir(args), Http(args.origin)
    state = load_state(home)
    root_hex, entry = _root_entry(args, state)
    if "policy_id" not in entry:
        raise RunError("root %s is not in the local state; run genesis with this key first" % root_hex)
    root = bytes.fromhex(root_hex)
    context = {"home_root": root}
    for key, value in (("world_id", args.world), ("cut", args.cut), ("terms", args.terms)):
        if value:
            context[key] = _raw32(value, "--" + key)
    if entry.get("private") and entry.get("origin") != http.origin:
        raise RunError("a private submission must use the root's original origin")
    if args.batch is not None:
        text = sys.stdin.read() if args.batch == "-" else Path(args.batch).read_text()
        compiled = compile_batch(text, context)
    else:
        compiled = compile_l1(args.expression, context)
    if not compiled["acts"]:
        raise RunError("a %s statement is not an act; nothing to submit" % compiled["kind"])
    if compiled["unbound"]:
        raise RunError("this effect also needs: " + ", ".join("--" + k.replace("_id", "") for k in compiled["unbound"]))
    seed = load_seed(args)
    writer_n = entry["writer_n"] if args.writer_n is None else args.writer_n
    built = build_commit(seed, root, writer_n, compiled["acts"], compiled["objects"],
                         bytes.fromhex(entry["policy_id"]), entry.get("policy_epoch", 0),
                         entry.get("key_epoch", 0), [bytes.fromhex(p) for p in entry.get("parents", [])])
    evidence = None
    if args.evidence:
        evidence = os.fdopen(os.open(args.evidence, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w")
    try:
        answer = read_answer(*http.post("/v4/ni", built["frame"])[::2])
        if answer[0] != RESP_RECEIPT:
            return 1, refusal(answer)
        receipt = verify_receipt(answer[1], origin_key(args, http, state), root=root, bundle_id=built["bundle_id"])
        entry.update({"writer_n": writer_n + 1, "parents": [built["intent_id"].hex()],
                      "height": receipt["seq"], "policy_epoch": receipt["policy_epoch"]})
        state["roots"][root_hex] = entry
        save_state(home, state)
        if evidence:
            json.dump({"commit_cbor_hex": built["frame"].hex(),
                       "receipt_cbor_hex": cbor_encode(answer[1]).hex()}, evidence)
            evidence.flush()
            os.fsync(evidence.fileno())
    finally:
        if evidence:
            evidence.close()
    out = describe(compiled)
    if args.batch is not None:
        out["lines"] = compiled["lines"]
    if args.evidence:
        out["evidence"] = args.evidence
    out.update({"ok": True, "root": root_hex, "intent": built["intent_id"].hex(),
                "bundle": built["bundle_id"].hex(), "utterances": [u.hex() for u in built["utterances"]],
                "receipt": receipt, "receipt_verified": True})
    return 0, out


def cmd_world(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    http = Http(args.origin)
    text = args.expression.strip()
    private = getattr(args, "private", False)
    auth = None
    if private:
        root_hex, entry = _root_entry(args, load_state(home_dir(args)))
    if not text.startswith("?"):
        if not private:
            root_hex, _ = _root_entry(args, load_state(home_dir(args)))
        text = "? { +root:#%s%s } : %s" % (root_hex, ", vis:1" if private else "", text)
    compiled = compile_l1(text)
    if compiled["kind"] != "world_query":
        raise RunError("expected a world query:  ? { +root:#R } : +q(a)")
    if private:
        world = compiled["object"]
        if world[0] != [bytes.fromhex(root_hex)] or world[6] != 1:
            raise RunError("use one local --root with vis:1, or give just the claims to world --private")
        auth = private_read(args, http, entry, bytes.fromhex(root_hex), OP_QUERY_WORLD)
    cut = _raw32(args.cut, "--cut") if args.cut else ZERO32
    query = build_world_query(compiled["object"], compiled["query_claims"], cut, args.fuel,
                              objects=world_objects(compiled), read_auth=auth)
    answer = read_answer(*http.post("/v4/ni", query)[::2])
    if answer[0] != RESP_WORLD:
        return 1, refusal(answer)
    if len(answer) != 6 or not isinstance(answer[3], list):
        raise RunError("the world answer has an unexpected shape")
    rows = []
    for row in answer[3]:
        if not isinstance(row, list) or len(row) != 7 or row[1] not in VERDICT_NAMES:
            raise RunError("a world row has an unexpected shape")
        rows.append({"claim": row[0].hex(), "verdict": VERDICT_NAMES[row[1]], "status": row[1],
                     "supported": row[2], "opposed": row[3], "support": [x.hex() for x in row[4]],
                     "blockers": [x.hex() for x in row[5]], "coverage": row[6]})
    if private:
        _need(answer[1] == compiled["id"] and sorted(r["claim"] for r in rows) ==
              sorted(c.hex() for c in compiled["query_claims"]), "private answer does not match the query")
        _need(cut == ZERO32 or answer[2] == cut, "private answer is for a different cut")
    out = {"ok": True, "world": compiled["id"].hex(), "world_matches": answer[1] == compiled["id"],
           "cut": answer[2].hex(), "rows": rows, "fuel_used": answer[4], "resume_cursor": answer[5].hex()}
    if any(row["verdict"] == "UNAVAILABLE" for row in rows):
        if private:
            out["hint"] = "Check the signed head, authorization and missing objects. UNAVAILABLE is not OUT."
        elif not args.expression.strip().startswith("?") and load_state(home_dir(args)).get("roots", {}).get(root_hex, {}).get("private"):
            out["hint"] = "This is a local private root. Use world --private to authorize the read."
    return 0, out


def cmd_checkpoint(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    http = Http(args.origin)
    said = _json_body(*http.get("/v4/ni/checkpoint?format=json"), "checkpoint")
    root_hex = said.get("checkpoint_root") or said.get("root") or ""
    entries = said.get("entries") or []
    header = said.get("header") or {}
    roots = [e.get("root", "") if isinstance(e, dict) else "" for e in entries]
    checks = {
        "root_is_32_bytes": bool(re.fullmatch(r"[0-9a-f]{64}", str(root_hex))),
        "entries_sorted_and_unique": roots == sorted(set(roots)) and all(re.fullmatch(r"[0-9a-f]{64}", r) for r in roots),
        "entry_count_matches": not isinstance(header, dict) or header.get("entry_count", len(entries)) == len(entries),
    }
    try:
        checks["root_recomputed_from_directory"] = checkpoint_root(
            [header["network"], header["format"], header["checkpoint_seq"],
             bytes.fromhex(header["prev_checkpoint"]), header["entry_count"]],
            [[bytes.fromhex(e["root"]), e["height"], bytes.fromhex(e["log_root"]),
              bytes.fromhex(e["state_root"]), e["policy_epoch"]] for e in entries]).hex() == root_hex
    except (KeyError, TypeError, ValueError):
        checks["root_recomputed_from_directory"] = False
    origin = fetch_origin(http)
    ok = all(checks.values())
    return (0 if ok else 1), {
        "ok": ok, "checkpoint_root": root_hex, "header": header, "entries": entries, "checks": checks,
        "origin_signed_the_same_root": origin["checkpoint_root"] == root_hex,
        "gate_sha256": origin["gate_sha256"],
    }


def _sync_rows(said: Dict[str, Any]) -> List[List[Any]]:
    """Rows of a JSON sync page as [i, B, bundle_cbor, objects_cbor, receipt_cbor, proof]."""
    out = []
    for row in said.get("rows") or []:
        try:
            if isinstance(row, dict):
                seq = row["seq"] if "seq" in row else row["i"]
                proof = row.get("proof", row.get("log_proof", []))
                fields = [row.get("bundle", row.get("bundle_id")), row["bundle_cbor"],
                          row.get("objects_cbor", ""), row["receipt_cbor"]]
            else:
                seq, proof, fields = row[0], row[5], list(row[1:5])
            out.append([seq] + [bytes.fromhex(x or "") for x in fields] + [[bytes.fromhex(p) for p in proof]])
        except (KeyError, IndexError, TypeError, ValueError):
            raise VerifyError("a sync row has an unexpected shape") from None
    return out


def _state_out(st: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if st is None:
        return None
    return {"next": st["next"], "S": st["S"].hex(), "A": st["A"].hex(), "L": st["L"].hex(),
            "peaks": None if st["peaks"] is None else [[h, x.hex()] for h, x in st["peaks"]],
            "keys": {k.hex(): v.hex() for k, v in st["keys"].items()}, "keys_complete": st["keys_complete"],
            "counters": None if st["counters"] is None else {k.hex(): n for k, n in st["counters"].items()},
            "network": st["network"]}


def _state_in(st: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not st or "keys" not in st:               # nothing saved, or saved by an older client: start over
        return None
    return {"next": st["next"], "S": bytes.fromhex(st["S"]), "A": bytes.fromhex(st["A"]), "L": bytes.fromhex(st["L"]),
            "peaks": None if st.get("peaks") is None else [(h, bytes.fromhex(x)) for h, x in st["peaks"]],
            "keys": {bytes.fromhex(k): bytes.fromhex(v) for k, v in st["keys"].items()},
            "keys_complete": st["keys_complete"],
            "counters": None if st["counters"] is None else {bytes.fromhex(k): n for k, n in st["counters"].items()},
            "network": st["network"]}


def fetch_sync_page(http: Http, root: bytes, start: int, limit: int,
                    read_auth: Optional[List[Any]] = None) -> Tuple[List[List[Any]], Optional[int], Optional[int]]:
    """One page of a root's log: (rows, head, error_code). JSON is asked for; a server
    that answers canonical CBOR instead ([3, R, from_seq, head, rows]) is read as well.
    `head` is the sequence number of the root's last row, as the server states it."""
    if read_auth:
        status, _, body = http.post("/v4/ni", build_sync(root, start, limit, read_auth))
        answer = read_answer(status, body)
        if answer[0] == RESP_ERROR:
            return [], None, refusal(answer)["error_code"]
        _need(len(answer) == 5 and answer[:4] == [RESP_SYNC, root, start, read_auth[2]]
              and isinstance(answer[4], list), "private sync does not match its request or signed head")
        _need(all(isinstance(row, list) and len(row) == 6 and row[0] == start + i <= read_auth[2]
                  for i, row in enumerate(answer[4])), "invalid private sync range")
        return answer[4], answer[3], None
    status, headers, body = http.get("/v4/ni/sync?root=%s&from_seq=%d&limit=%d&format=json" % (root.hex(), start, limit))
    if "json" in headers.get("content-type", "") or body[:1] == b"{":
        try:
            said = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise RunError("sync answered HTTP %d with a body that is not JSON" % status) from None
        if isinstance(said, dict) and said.get("error"):
            return [], None, said["error"]
        if status != 200 or not isinstance(said, dict):
            raise RunError("sync answered HTTP %d" % status)
        head = said.get("head")
        return _sync_rows(said), head if isinstance(head, int) and not isinstance(head, bool) else None, None
    answer = read_answer(status, body)
    if answer[0] == RESP_ERROR:
        return [], None, refusal(answer)["error_code"]
    if answer[0] != RESP_SYNC or len(answer) != 5 or answer[1] != root or not isinstance(answer[4], list):
        raise RunError("the sync answer has an unexpected shape")
    return [list(r) for r in answer[4]], answer[3], None


def cmd_mirror_sync(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    home, http = home_dir(args), Http(args.origin)
    state = load_state(home)
    root_hex, entry = _root_entry(args, state)
    root = bytes.fromhex(root_hex)
    auth = private_read(args, http, entry, root, OP_SYNC)
    pub = origin_key(args, http, state)
    mirror = None if args.restart or args.from_seq is not None else _state_in(entry.get("mirror"))
    position = args.from_seq if args.from_seq is not None else (mirror["next"] if mirror else 0)
    seed_keys = None
    if mirror is None and position > 0:             # starting late: read row 0 for the charter's keys
        first, _, error = fetch_sync_page(http, root, 0, 1, auth)
        if not error and first:
            seed_keys = mirror_verify(root, first[:1], pub)["state"]["keys"]
    totals: Dict[str, Any] = {}
    pages, head, withheld = 0, None, False
    while pages < args.max_pages:
        rows, said_head, error = fetch_sync_page(http, root, position, args.limit, auth)
        if error:
            return 1, {"ok": False, "error_code": error, "error": ERROR_NAMES.get(error, "UNKNOWN")}
        head = said_head if said_head is not None else head
        if rows:
            result = mirror_verify(root, rows, pub, mirror, keys=seed_keys)
            mirror = result["state"]
            position = mirror["next"]
            for key, value in result["report"].items():
                totals[key] = value if not isinstance(value, int) or isinstance(value, bool) else totals.get(key, 0) + value
            pages += 1
        # A page may be shorter than --limit (the server caps pages by bytes too), so the
        # only signs of the end are the server's own head and an empty page.
        if head is not None and position > head:
            break
        if not rows:
            withheld = head is not None and position <= head
            break
    complete = not withheld and (head is None or position > head)
    entry["mirror"] = _state_out(mirror)
    state["roots"][root_hex] = entry
    save_state(home, state)
    out = {"ok": not withheld, "root": root_hex, "verified_through": position - 1 if position else None,
           "server_head": head, "complete": complete, "pages": pages, "report": totals, "origin_pub": pub.hex(),
           "head": None if mirror is None else {"log_root": mirror["L"].hex(), "state_root": mirror["S"].hex()}}
    if withheld:
        out.update({"error": "VERIFY", "reason": "the server returned no rows below the head it states"})
    return (1 if withheld else 0), out


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ni-agent", description="Agent client for ni v4.")
    ap.add_argument("--version", action="version", version="ni-agent " + AGENT_VERSION)
    sub = ap.add_subparsers(dest="command", required=True)

    def add(name: str, fn: Any, text: str, online: bool = True, key: bool = False) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=text)
        p.set_defaults(run=fn)
        p.add_argument("--home", help="state folder (default ~/.ni-agent-v4, or NI_AGENT_HOME)")
        if online:
            p.add_argument("--origin", default=os.environ.get("NI_ORIGIN", DEFAULT_ORIGIN))
            p.add_argument("--origin-pub", help="the origin's Ed25519 key in hex, if you already hold it")
        if key:
            p.add_argument("--key", help="key file (default <home>/key)")
        return p

    p = add("keygen", cmd_keygen, "create an Ed25519 key", online=False)
    p.add_argument("--out")
    p.add_argument("--force", action="store_true")

    p = add("compile-l1", cmd_compile, "compile one L1 statement locally", online=False)
    p.add_argument("expression")
    for flag in ("--root", "--world", "--cut", "--terms"):
        p.add_argument(flag, help="32 bytes in hex; context for an effect statement")

    p = add("verify-attestation", cmd_verify_attestation, "check a saved attestation offline", online=False)
    p.add_argument("file", help="JSON or CBOR-hex file, or - for standard input")
    p.add_argument("--nonce", required=True)
    p.add_argument("--gate-sha256", required=True)
    p.add_argument("--origin-pub")

    add("origin", cmd_origin, "fetch and check the signed origin descriptor")

    p = add("verify-gate", cmd_verify_gate, "check the published gate source and a fresh attestation")
    p.add_argument("--expect-g", help="a gate hash you computed or received elsewhere")

    p = add("genesis", cmd_genesis, "create a root owned by your key", key=True)
    p.add_argument("--private", action="store_true")

    p = add("submit", cmd_submit, "commit one statement or a batch to a root", key=True)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("expression", nargs="?")
    source.add_argument("--batch", metavar="FILE", help="one separate L1 act per line in FILE, or - for stdin")
    p.add_argument("--evidence", metavar="FILE", help="save signed commit and receipt in a new private file")
    p.add_argument("--root")
    p.add_argument("--writer-n", type=int)
    for flag in ("--world", "--cut", "--terms"):
        p.add_argument(flag, help="32 bytes in hex; context for an effect statement")

    p = add("verify-submission", cmd_verify_submission, "verify a saved signed commit and receipt offline", online=False)
    p.add_argument("file")
    p.add_argument("--origin-pub", required=True, help="trusted origin verification key in hex")
    p.add_argument("--root", required=True, help="expected root in hex")
    p.add_argument("--batch", help="also verify each act against this expected batch file")

    p = add("world", cmd_world, "ask for verdicts in a reader-relative world", key=True)
    p.add_argument("--private", action="store_true", help="sign an owner read for a local single-writer private root")
    p.add_argument("expression", help="'? { +root:#R } : +q(a)', or just the claims for your default root")
    p.add_argument("--root")
    p.add_argument("--cut")
    p.add_argument("--fuel", type=int, default=MAX_FUEL_PER_QUERY)

    add("checkpoint", cmd_checkpoint, "fetch the public checkpoint")

    p = add("mirror-sync", cmd_mirror_sync, "fetch a root's signed log and check it offline", key=True)
    p.add_argument("--private", action="store_true", help="use authorized sync for a local single-writer private root")
    p.add_argument("--root")
    p.add_argument("--from", dest="from_seq", type=int)
    p.add_argument("--limit", type=int, default=32)
    p.add_argument("--max-pages", type=int, default=1000)
    p.add_argument("--restart", action="store_true", help="ignore the saved position and start at 0")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with (state_lock(home_dir(args)) if args.command in ("genesis", "submit", "mirror-sync", "keygen")
              else contextlib.nullcontext()):
            code, out = args.run(args)
    except (L1Error, CodecError) as exc:
        code, out = 2, {"ok": False, "error": "L1", "reason": str(exc)}
    except VerifyError as exc:
        code, out = 1, {"ok": False, "error": "VERIFY", "reason": str(exc)}
    except (RunError, OSError, ValueError) as exc:
        code, out = 2, {"ok": False, "error": "RUN", "reason": str(exc)}
    print(json.dumps(out, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
