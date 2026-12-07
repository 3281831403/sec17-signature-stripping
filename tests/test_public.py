"""Public smoke tests for signed bundle verification."""

from __future__ import annotations

import hashlib
import hmac

import pytest

import sigstrip
from sigstrip import (
    ALGS,
    SIG_MAX,
    STAGES,
    TAG,
    canonical,
    make_key,
    new_ledger,
    open_bundle,
    parameters,
    sign,
    transcript,
)

KEY1 = make_key(b"secret-one")
KEY2 = make_key(b"secret-two")
RING = {"kid1": KEY1, "kid2": KEY2}


def u16(value):
    return value.to_bytes(2, "big")


def spec_canonical(headers):
    out = b""
    for name, value in sorted((key.lower(), val) for key, val in headers.items()):
        out += u16(len(name)) + name.encode("ascii") + u16(len(value)) + value.encode("ascii")
    return out


def spec_transcript(ident, payload, headers, not_before, not_after):
    return (
        TAG
        + u16(len(ident)) + ident.encode("ascii")
        + b"|" + hashlib.sha256(payload).digest()
        + b"|" + spec_canonical(headers)
        + b"|" + str(not_before).encode("ascii")
        + b"|" + str(not_after).encode("ascii")
    )


def base_bundle(**overrides):
    bundle = {
        "id": "bundle-one",
        "payload": b"payload-bytes",
        "headers": {"host": "api.example", "x-trace": "abc"},
        "signatures": [],
        "not_before": 10,
        "not_after": 100,
    }
    bundle.update(overrides)
    return bundle


def signed(bundle, kids=("kid1",)):
    bundle = dict(bundle)
    bundle["signatures"] = [sign(bundle, kid, RING) for kid in kids]
    return bundle


def test_parameters_and_canonical_headers() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["algs"] == list(ALGS) == ["hs256"]
    assert parameters()["sig_max"] == SIG_MAX == 4
    assert parameters()["tag"] == TAG == b"SIGv1"
    assert canonical({"host": "api.example"}) == canonical({"Host": "api.example"})
    assert canonical({"b": "2", "a": "1"}) == canonical({"a": "1", "b": "2"})
    assert canonical({"a": "1"}) != canonical({"a": "2"})
    assert canonical({"a": "1", "b": "2"}) != canonical({"ab": "12"})
    with pytest.raises(ValueError):
        canonical({"host": "a", "Host": "b"})
    with pytest.raises(ValueError):
        canonical({"Host Name": "a"})
    with pytest.raises(ValueError):
        canonical({})


def test_transcript_and_signature() -> None:
    bundle = base_bundle()
    body = transcript("bundle-one", b"payload-bytes", bundle["headers"], 10, 100)
    assert body == spec_transcript("bundle-one", b"payload-bytes", bundle["headers"], 10, 100)
    assert body != transcript("bundle-two", b"payload-bytes", bundle["headers"], 10, 100)
    assert body != transcript("bundle-one", b"payload-bytez", bundle["headers"], 10, 100)
    assert body != transcript("bundle-one", b"payload-bytes", bundle["headers"], 10, 101)
    signature = sign(bundle, "kid1", RING)
    expected = hmac.new(KEY1["secret"], body, hashlib.sha256).hexdigest()
    assert signature == {"kid": "kid1", "alg": "hs256", "value": expected}
    with pytest.raises(ValueError):
        sign(bundle, "kid9", RING)


def test_verify_single_and_multiple() -> None:
    ledger = new_ledger()
    one = open_bundle(signed(base_bundle()), RING, 50, ledger)
    assert one["state"] == "accepted" and one["stage"] == "verdict"
    assert one["stages"] == list(STAGES)
    assert one["signers"] == ["kid1"]
    assert ledger["count"] == 1
    two = open_bundle(signed(base_bundle(), ("kid1", "kid2")), RING, 50, new_ledger())
    assert two["state"] == "accepted"
    assert two["signers"] == ["kid1", "kid2"]


def test_tampering_and_stripping() -> None:
    good = signed(base_bundle(), ("kid1", "kid2"))
    tampered = dict(good)
    tampered["headers"] = {"host": "evil.example", "x-trace": "abc"}
    assert open_bundle(tampered, RING, 50, new_ledger())["state"] == "rejected"
    broken = dict(good)
    broken["signatures"] = [good["signatures"][0], dict(good["signatures"][1], value="00" * 32)]
    verdict = open_bundle(broken, RING, 50, new_ledger())
    assert verdict["state"] == "rejected"
    assert verdict["stage"] == "verify" and verdict["signers"] is None
    stripped = dict(good)
    stripped["signatures"] = [good["signatures"][1]]
    assert open_bundle(stripped, RING, 50, new_ledger())["state"] == "accepted"


def test_window_revocation_and_replay() -> None:
    bundle = signed(base_bundle())
    assert open_bundle(bundle, RING, 10, new_ledger())["state"] == "accepted"
    assert open_bundle(bundle, RING, 100, new_ledger())["state"] == "accepted"
    stale = open_bundle(bundle, RING, 9, new_ledger())
    assert (stale["stage"], stale["reason"]) == ("policy", "stale")
    expired = open_bundle(bundle, RING, 101, new_ledger())
    assert (expired["stage"], expired["reason"]) == ("policy", "expired")
    revoked = {"kid1": make_key(b"secret-one", revoked=True), "kid2": KEY2}
    assert open_bundle(bundle, revoked, 50, new_ledger())["state"] == "rejected"
    ledger = new_ledger()
    assert open_bundle(bundle, RING, 50, ledger)["state"] == "accepted"
    replay = open_bundle(bundle, RING, 50, ledger)
    assert (replay["stage"], replay["reason"]) == ("verdict", "replay_bundle")
    assert ledger["count"] == 1 and len(ledger["used"]) == 1