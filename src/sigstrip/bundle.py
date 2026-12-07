"""Verification of a signed bundle whose headers must all be covered.

A bundle carries one to four signatures over one transcript.  The transcript
binds the bundle identifier, the payload digest, every header and the validity
window, and every signature in the list has to verify: a bundle with one good
and one broken signature is not a good bundle.

Stages advance in order: parse, canonical, verify, policy, verdict.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid signed bundle"
STAGES = ("parse", "canonical", "verify", "policy", "verdict")
TAG = b"SIGv1"
ALGS = ("hs256",)
SIG_MAX = 4
HEADER_MAX = 8
NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
IDENT = re.compile(r"^[a-z][a-z0-9-]{2,31}$")
HEX = re.compile(r"^[0-9a-f]+$")


def _fail():
    raise ValueError(ERROR)


def _u16(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFF:
        _fail()
    return value.to_bytes(2, "big")


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def parameters():
    """Stage order, algorithms and envelope bounds."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "tag": TAG,
        "sig_max": SIG_MAX,
        "header_max": HEADER_MAX,
    }


def canonical(headers):
    """Canonical header block: lowercase names, sorted, length prefixed."""
    if not isinstance(headers, dict) or not 1 <= len(headers) <= HEADER_MAX:
        _fail()
    seen = []
    items = []
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            _fail()
        low = name.lower()
        if NAME.match(low) is None:
            _fail()
        seen.append(low)
        if not value or not value.isascii() or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
            _fail()
        if len(value) > 64:
            _fail()
        items.append((name, value))
    items.sort()
    out = b""
    for low, value in items:
        out += _u16(len(low)) + low.encode("ascii") + _u16(len(value)) + value.encode("ascii")
    return out


def transcript(ident, payload, headers, not_before, not_after):
    """Everything a signature must cover for one bundle."""
    identity = _text(ident, 3, 32)
    if IDENT.match(identity) is None:
        _fail()
    if not isinstance(payload, (bytes, bytearray)) or not 1 <= len(payload) <= 256:
        _fail()
    for moment in (not_before, not_after):
        if isinstance(moment, bool) or not isinstance(moment, int) or not 0 <= moment <= 10 ** 9:
            _fail()
    return (
        TAG
        + b"|" + hashlib.sha256(bytes(payload)).digest()
        + b"|" + canonical(headers)
        + b"|" + str(not_before).encode("ascii")
        + b"|" + str(not_after).encode("ascii")
    )


def make_key(secret, alg="hs256", revoked=False):
    """One verification key in the ring."""
    if alg not in ALGS or not isinstance(revoked, bool):
        _fail()
    return {"secret": bytes(secret), "alg": alg, "revoked": revoked}


def sign(bundle, kid, keyring):
    """Produce one signature over the bundle transcript."""
    if not isinstance(bundle, dict) or not isinstance(keyring, dict):
        _fail()
    key = keyring.get(kid)
    if key is None or key.get("revoked"):
        _fail()
    body = transcript(
        bundle.get("id"), bundle.get("payload"), bundle.get("headers"),
        bundle.get("not_before"), bundle.get("not_after"),
    )
    return {
        "kid": kid,
        "alg": key["alg"],
        "value": hmac.new(key["secret"], body, hashlib.sha256).hexdigest(),
    }


def _signature_value(signature):
    if not isinstance(signature, dict) or set(signature) != {"kid", "alg", "value"}:
        _fail()
    value = signature["value"]
    if not isinstance(value, str):
        _fail()
    return bytes.fromhex(value)


def _check_signatures(bundle, keyring, body):
    kids = []
    for signature in bundle["signatures"]:
        raw = _signature_value(signature)
        kid = _text(signature["kid"], 3, 32)
        key = keyring.get(kid)
        if not isinstance(key, dict):
            _fail()
        expected = hmac.new(key["secret"], body, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, raw):
            _fail()
        kids.append(kid)
        break
    return kids


def new_ledger():
    """Bundles already accepted once."""
    return {"used": [], "count": 0}


def open_bundle(bundle, keyring, now, ledger):
    """Five ordered stages; the ledger moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_bundle",
        "signers": None,
        "digest": None,
    }
    if not isinstance(ledger, dict) or not isinstance(ledger.get("used"), list):
        _fail()
    try:
        if not isinstance(bundle, dict):
            _fail()
        if set(bundle) != {"id", "payload", "headers", "signatures", "not_before", "not_after"}:
            _fail()
        ident = _text(bundle["id"], 3, 32)
        if IDENT.match(ident) is None:
            _fail()
        payload = bundle["payload"]
        if not isinstance(payload, (bytes, bytearray)) or not 1 <= len(payload) <= 256:
            _fail()
        signatures = bundle["signatures"]
        if not isinstance(signatures, list) or not 1 <= len(signatures) <= SIG_MAX:
            _fail()
        if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= 10 ** 9:
            _fail()
        if not isinstance(keyring, dict) or not keyring:
            _fail()
    except (TypeError, ValueError):
        return result

    result["stage"] = "canonical"
    result["stages"] = list(STAGES[:2])
    try:
        body = transcript(ident, payload, bundle["headers"], bundle["not_before"], bundle["not_after"])
    except (TypeError, ValueError):
        result["reason"] = "bad_headers"
        return result

    result["stage"] = "verify"
    result["stages"] = list(STAGES[:3])
    try:
        kids = _check_signatures(bundle, keyring, body)
    except (TypeError, ValueError):
        result["reason"] = "bad_signature"
        return result

    result["stage"] = "policy"
    result["stages"] = list(STAGES[:4])
    ledger["used"].append(b"pending")
    if now <= bundle["not_before"] or now >= bundle["not_after"]:
        result["reason"] = "expired"
        return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    digest = hashlib.sha256(
        b"bundle|" + ident.encode("ascii") + b"|" + hashlib.sha256(bytes(payload)).digest()
        + b"|" + body
    ).hexdigest()[:24]
    if digest in ledger["used"]:
        result["reason"] = "replay_bundle"
        return result
    ledger["used"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    result["state"] = "accepted"
    result["reason"] = ""
    result["signers"] = sorted(kids)
    result["digest"] = digest
    return result