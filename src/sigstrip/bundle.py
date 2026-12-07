"""Verification of a signed bundle whose headers must all be covered.

A bundle carries one to four signatures over one transcript.  The transcript
binds the bundle identifier, the payload digest, every header and the validity
window, and every signature in the list has to verify: a bundle with one good
and one broken signature is not a good bundle.

Stages advance in order: parse, canonical, verify, policy, verdict.  A failure
in one stage stops the pipeline before the next stage, and the returned stage
trajectory contains only the stages actually walked.  The ledger is touched
only at the verdict, so every rejection leaves it untouched.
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
HEX = re.compile(r"^[0-9a-f]{64}$")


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
    """Canonical header block: lowercase names, sorted, length prefixed.

    Names are lowercased before sorting and encoding; both name and value get
    a two-byte big-endian length prefix.  Two headers whose names differ only
    in case collide on the same lowercased name and are rejected outright
    instead of one silently overwriting the other.
    """
    if not isinstance(headers, dict) or not 1 <= len(headers) <= HEADER_MAX:
        _fail()
    seen = set()
    items = []
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, str):
            _fail()
        low = name.lower()
        if NAME.match(low) is None:
            _fail()
        if low in seen:
            # Same header name under different case: refuse, never overwrite.
            _fail()
        seen.add(low)
        if not value or not value.isascii() or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
            _fail()
        if len(value) > 64:
            _fail()
        items.append((low, value))
    items.sort()
    out = b""
    for low, value in items:
        out += _u16(len(low)) + low.encode("ascii") + _u16(len(value)) + value.encode("ascii")
    return out


def transcript(ident, payload, headers, not_before, not_after):
    """Everything a signature must cover for one bundle.

    Fixed order: envelope identifier, payload digest, the full canonical
    header block, then the two window ends.  Every segment carries an
    unambiguous framing (a length prefix or a ``|`` boundary), so dropping a
    segment can never make two different envelopes map to the same bytes.
    """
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
        + _u16(len(identity)) + identity.encode("ascii")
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
    """Validate one signature object and return its raw 32-byte value.

    The value must be exactly 64 lowercase hexadecimal characters: uppercase
    letters, whitespace, truncation and non-hex characters all fail here.
    """
    if not isinstance(signature, dict) or set(signature) != {"kid", "alg", "value"}:
        _fail()
    value = signature["value"]
    if not isinstance(value, str) or HEX.match(value) is None:
        _fail()
    return bytes.fromhex(value)


def _check_signatures(bundle, keyring, body):
    """Verify every signature in the list; one failure rejects the bundle."""
    kids = []
    declared = set()
    for signature in bundle["signatures"]:
        raw = _signature_value(signature)
        kid = _text(signature["kid"], 3, 32)
        if kid in declared:
            # The same signer must not appear twice in one envelope.
            _fail()
        declared.add(kid)
        key = keyring.get(kid)
        if not isinstance(key, dict):
            _fail()
        registered_alg = key.get("alg")
        if registered_alg not in ALGS or signature["alg"] != registered_alg:
            # The signature algorithm must match the key registration; an
            # unknown algorithm is never treated as a pass.
            _fail()
        secret = key.get("secret")
        if not isinstance(secret, (bytes, bytearray)):
            _fail()
        expected = hmac.new(bytes(secret), body, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, raw):
            _fail()
        kids.append(kid)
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
    # The window is inclusive: landing exactly on either end is still valid.
    if now < bundle["not_before"]:
        result["reason"] = "stale"
        return result
    if now > bundle["not_after"]:
        result["reason"] = "expired"
        return result
    for kid in kids:
        if keyring[kid].get("revoked"):
            # Any revoked signer on the envelope rejects the whole envelope.
            result["reason"] = "revoked"
            return result

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    # Binds identifier, payload, header set and window together: any change
    # to one of them changes the digest.
    digest = hashlib.sha256(
        b"bundle|" + ident.encode("ascii") + b"|" + hashlib.sha256(bytes(payload)).digest()
        + b"|" + body
    ).hexdigest()[:24]
    if digest in ledger["used"]:
        result["reason"] = "replay_bundle"
        return result
    # The ledger is mutated only here, on a successful verdict.
    ledger["used"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    result["state"] = "accepted"
    result["reason"] = ""
    result["signers"] = sorted(kids)
    result["digest"] = digest
    return result
