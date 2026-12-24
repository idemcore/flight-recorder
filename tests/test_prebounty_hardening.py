# SPDX-License-Identifier: Apache-2.0
"""Pre-bounty hardening gate: strict Ed25519 (no fallback), JSON depth 32 + RFC 8785 ordering,
lone surrogates / invalid UTF-8, strict canonical base64url, duplicate receipt_id."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from idemcore_flight_recorder import crypto
from idemcore_flight_recorder.anchor import LocalImmutableHarnessWriter
from idemcore_flight_recorder.bundle import export_auditor_bundle
from idemcore_flight_recorder.crypto import (
    Base64UrlError,
    SignerKey,
    b64url_decode,
    b64url_encode,
    strict_ed25519_problem,
    strict_ed25519_verify,
    verify_domain_signature_checked,
)
from idemcore_flight_recorder.gateway import FlightRecorderGateway, UpstreamResult
from idemcore_flight_recorder.strict_json import (
    MAX_JSON_DEPTH,
    StrictJsonError,
    canonical_json_bytes,
    loads_strict_json,
)
from idemcore_flight_recorder.verifier import verify_bundle

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
PROKURA_VECTORS = VECTORS_DIR / "ed25519-strict-vectors.json"
IDEMCORE_VECTORS = VECTORS_DIR / "idemcore-verifier-ed25519-strict-vectors.json"
SRC = Path(__file__).resolve().parents[1] / "src"


def _load_vectors(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["vectors"]


def _expected_reject_codes(v: dict) -> set[str]:
    vid = v["id"]
    if vid == "valid-S-plus-L":
        return {"E_ED25519_S_OUT_OF_RANGE"}
    if "y-plus-p" in vid:
        return {"E_ED25519_NONCANONICAL_A"}
    if "small-order-R" in vid:
        return {"E_ED25519_SMALL_ORDER_R"}
    return {"E_ED25519_SMALL_ORDER_A"}


# --------------------------------------------------------------------------- 1. strict Ed25519

def test_prokura_vector_file_is_the_published_one():
    import hashlib
    digest = hashlib.sha256(PROKURA_VECTORS.read_bytes()).hexdigest()
    assert digest == "95207fceea8c29ab13a8ff410ca899ba10928ec4cc724b7dd2d6e90fc6fdf618"
    doc = json.loads(PROKURA_VECTORS.read_text(encoding="utf-8"))
    assert len(doc["vectors"]) == 10
    assert len(doc["smallOrderPoints"]) == 8


@pytest.mark.parametrize("vec", _load_vectors(PROKURA_VECTORS), ids=lambda v: v["id"])
def test_prokura_strict_ed25519_vectors(vec):
    ok, code, _reason = strict_ed25519_verify(
        bytes.fromhex(vec["publicKey"]), bytes.fromhex(vec["signature"]), bytes.fromhex(vec["message"])
    )
    if vec["expect"] == "accept":
        assert ok and code is None
    else:
        assert not ok
        assert code in _expected_reject_codes(vec), (vec["id"], code)


@pytest.mark.parametrize("vec", _load_vectors(IDEMCORE_VECTORS), ids=lambda v: v["id"])
def test_idemcore_verifier_strict_ed25519_vectors(vec):
    ok, code, _reason = strict_ed25519_verify(
        bytes.fromhex(vec["publicKey"]), bytes.fromhex(vec["signature"]), bytes.fromhex(vec["message"])
    )
    if vec["expect"] == "accept":
        assert ok and code is None
    else:
        assert not ok
        assert code in _expected_reject_codes(vec), (vec["id"], code)


def test_every_small_order_point_rejected_as_A_and_as_R_with_both_sign_bits():
    doc = json.loads(PROKURA_VECTORS.read_text(encoding="utf-8"))
    valid = doc["vectors"][0]
    good_pub = bytes.fromhex(valid["publicKey"])
    good_sig = bytes.fromhex(valid["signature"])
    for pt in doc["smallOrderPoints"]:
        raw = bytearray(bytes.fromhex(pt["publicKey"]))
        for flip in (0x00, 0x80):
            enc = bytes(raw[:31] + bytes([(raw[31] & 0x7F) | flip]))
            prob_a = strict_ed25519_problem(enc, good_sig)
            assert prob_a is not None and prob_a[0] == "E_ED25519_SMALL_ORDER_A", (pt["id"], flip, prob_a)
            sig_r = enc + good_sig[32:]
            prob_r = strict_ed25519_problem(good_pub, sig_r)
            assert prob_r is not None and prob_r[0] == "E_ED25519_SMALL_ORDER_R", (pt["id"], flip, prob_r)


def test_non_canonical_R_y_plus_p_and_S_boundaries():
    doc = json.loads(PROKURA_VECTORS.read_text(encoding="utf-8"))
    valid = doc["vectors"][0]
    pub = bytes.fromhex(valid["publicKey"])
    sig = bytearray(bytes.fromhex(valid["signature"]))
    # R with y := y + p is not constructible for every R; use y = p (all-ed... with low byte ee) as R.
    r_y_eq_p = bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    prob = strict_ed25519_problem(pub, r_y_eq_p + bytes(sig[32:]))
    assert prob is not None and prob[0] == "E_ED25519_NONCANONICAL_R"
    # S == L (little endian) must be rejected.
    L = 2**252 + 27742317777372353535851937790883648493
    prob = strict_ed25519_problem(pub, bytes(sig[:32]) + L.to_bytes(32, "little"))
    assert prob is not None and prob[0] == "E_ED25519_S_OUT_OF_RANGE"
    # S with the high bits set (>= 2^253) must be rejected.
    prob = strict_ed25519_problem(pub, bytes(sig[:32]) + (1 << 255).to_bytes(32, "little"))
    assert prob is not None and prob[0] == "E_ED25519_S_OUT_OF_RANGE"


def test_not_on_curve_point_rejected():
    # Find a y whose x^2 is not a quadratic residue and that is not small-order.
    P = 2**255 - 19
    d = (-121665 * pow(121666, P - 2, P)) % P
    for y in range(2, 5000):
        y2 = y * y % P
        u = (y2 - 1) % P
        v = (d * y2 + 1) % P
        x2 = u * pow(v, P - 2, P) % P
        if x2 != 0 and pow(x2, (P - 1) // 2, P) == P - 1:
            break
    else:  # pragma: no cover
        pytest.fail("no off-curve y found")
    enc = y.to_bytes(32, "little")
    doc = json.loads(PROKURA_VECTORS.read_text(encoding="utf-8"))
    sig = bytes.fromhex(doc["vectors"][0]["signature"])
    prob = strict_ed25519_problem(enc, sig)
    assert prob is not None and prob[0] == "E_ED25519_INVALID_POINT_A"


def test_crypto_module_has_no_optional_strict_fallback():
    src = Path(crypto.__file__).read_text(encoding="utf-8")
    assert "from idemcore_verify" not in src and "import idemcore_verify" not in src
    assert "_strict_ed25519_problem = None" not in src
    assert "except ImportError" not in src


_STANDALONE_SCRIPT = r'''
import json, sys
# Simulate the optional idemcore_verify package being absent / unimportable.
class _Block:
    def find_spec(self, name, path=None, target=None):
        if name == "idemcore_verify" or name.startswith("idemcore_verify."):
            raise ImportError("blocked for standalone test: " + name)
        return None
sys.meta_path.insert(0, _Block())
sys.modules["idemcore_verify"] = None
from idemcore_flight_recorder.crypto import strict_ed25519_verify
from idemcore_flight_recorder.verifier import verify_bundle
assert "idemcore_verify.ed25519_strict" not in sys.modules
out = []
for path in sys.argv[1:-1]:
    for v in json.load(open(path, encoding="utf-8"))["vectors"]:
        ok, code, _ = strict_ed25519_verify(bytes.fromhex(v["publicKey"]), bytes.fromhex(v["signature"]), bytes.fromhex(v["message"]))
        out.append([v["id"], v["expect"], ok, code])
rep = verify_bundle(sys.argv[-1])
print(json.dumps({"vectors": out, "bundle_ok": rep.ok}))
'''


def test_standalone_without_idemcore_verify_is_fail_closed(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    env = dict(os.environ, PYTHONPATH=str(SRC))
    proc = subprocess.run(
        [sys.executable, "-c", _STANDALONE_SCRIPT, str(PROKURA_VECTORS), str(IDEMCORE_VECTORS), str(bundle)],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    res = json.loads(proc.stdout)
    assert res["bundle_ok"] is True
    assert len(res["vectors"]) == 28
    for vid, expect, ok, code in res["vectors"]:
        assert ok is (expect == "accept"), (vid, expect, ok, code)
        if not ok:
            assert code and code.startswith("E_ED25519_"), (vid, code)


def test_standalone_rejects_identity_forgery_in_bundle_receipt(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    doc = json.loads(PROKURA_VECTORS.read_text(encoding="utf-8"))
    forged = next(v for v in doc["vectors"] if v["id"] == "identity-sign1-key-forged")
    pub_path = bundle / "public_key.json"
    pub = json.loads(pub_path.read_text())
    pub["public_key_b64url"] = b64url_encode(bytes.fromhex(forged["publicKey"]))
    pub_path.write_text(json.dumps(pub))
    rp = bundle / "receipts" / "receipt-0001.json"
    r = json.loads(rp.read_text())
    r["signature"] = b64url_encode(bytes.fromhex(forged["signature"]))
    rp.write_text(json.dumps(r))
    env = dict(os.environ, PYTHONPATH=str(SRC))
    proc = subprocess.run(
        [sys.executable, "-c", _STANDALONE_SCRIPT, str(PROKURA_VECTORS), str(bundle)],
        capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["bundle_ok"] is False
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_ED25519_SMALL_ORDER_A" in rep.check_codes


# --------------------------------------------------------------------------- 2a. JSON depth

def _nest(levels: int) -> str:
    return "[" * levels + "]" * levels


def test_max_json_depth_is_32():
    assert MAX_JSON_DEPTH == 32


def test_depth_32_accepted_33_and_41_rejected():
    assert loads_strict_json(_nest(32)) == loads_strict_json(_nest(32))
    for levels in (33, 41, 64):
        with pytest.raises(StrictJsonError) as exc:
            loads_strict_json(_nest(levels))
        assert exc.value.code == "E_JSON_DEPTH"


def test_depth_counts_objects_too():
    def objs(n: int) -> str:
        return '{"a":' * n + "1" + "}" * n
    loads_strict_json(objs(32))
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json(objs(33))
    assert exc.value.code == "E_JSON_DEPTH"


def test_depth_41_receipt_rejected_by_bundle_verifier(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    rp = bundle / "receipts" / "receipt-0002.json"
    text = rp.read_text().rstrip("\n")
    rp.write_text(text[:-1] + ',"deep":' + _nest(40) + "}\n")
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_JSON_DEPTH" in rep.check_codes


# --------------------------------------------------------------------------- 2b. RFC 8785 key ordering

def test_rfc8785_utf16_key_ordering_astral_before_e000():
    obj = {"\ue000": 1, "\U0001F600": 2, "a": 3}
    out = canonical_json_bytes(obj).decode("utf-8")
    assert out == '{"a":3,"\U0001F600":2,"\ue000":1}'
    # Code-point order would put U+E000 before U+1F600; UTF-16 code-unit order does not.
    assert out.index("\U0001F600") < out.index("\ue000")


def test_rfc8785_ordering_nested_and_supplementary_pairs():
    obj = {"z": {"\U00010000": 1, "\ufffd": 2}, "\U0001F4A9": [{"\ue001": 1, "\U0001D11E": 2}]}
    out = canonical_json_bytes(obj).decode("utf-8")
    assert out == '{"z":{"\U00010000":1,"\ufffd":2},"\U0001F4A9":[{"\U0001D11E":2,"\ue001":1}]}'


def test_rfc8785_bmp_order_unchanged():
    assert canonical_json_bytes({"b": 1, "a": 2, "B": 3}) == b'{"B":3,"a":2,"b":1}'


# --------------------------------------------------------------------------- 2c. lone surrogates / invalid UTF-8

@pytest.mark.parametrize("raw", [
    '"\\ud800"',
    '"\\udfff"',
    '"\\udc00\\ud800"',
    '{"a":"x\\udbff"}',
    '{"\\ud800":1}',
    '["\\udc00"]',
    '{"a":{"b":["\\ud83d"]}}',
])
def test_lone_surrogates_rejected(raw):
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json(raw)
    assert exc.value.code == "E_LONE_SURROGATE"


def test_literal_lone_surrogate_in_input_rejected():
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json('{"a":"\ud800"}')
    assert exc.value.code == "E_LONE_SURROGATE"


def test_valid_surrogate_pair_escape_accepted():
    assert loads_strict_json('"\\ud83d\\ude00"') == "\U0001F600"


def test_canonical_bytes_reject_lone_surrogate_values():
    with pytest.raises(StrictJsonError) as exc:
        canonical_json_bytes({"a": "\udc00"})
    assert exc.value.code == "E_LONE_SURROGATE"


@pytest.mark.parametrize("raw", [
    b'{"a":"\xff"}',
    b'{"a":"\xc3\x28"}',
    b'{"a":"\xed\xa0\x80"}',  # CESU-8 encoded surrogate
    b'\xff\xfe{"a":1}',
])
def test_invalid_utf8_bytes_rejected(raw):
    with pytest.raises(StrictJsonError) as exc:
        loads_strict_json(raw)
    assert exc.value.code == "E_INVALID_UTF8"


def test_invalid_utf8_bundle_file_reports_explicit_code(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    rp = bundle / "receipts" / "receipt-0002.json"
    raw = bytearray(rp.read_bytes())
    raw[10] = 0xFF
    rp.write_bytes(bytes(raw))
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_INVALID_UTF8" in rep.check_codes


def test_lone_surrogate_bundle_receipt_rejected(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    rp = bundle / "receipts" / "receipt-0002.json"
    text = rp.read_text()
    obj = json.loads(text)
    rp.write_text(text.replace('"model":"%s"' % obj["model"], '"model":"\\ud800"', 1))
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_LONE_SURROGATE" in rep.check_codes


# --------------------------------------------------------------------------- 2d. strict base64url

def test_b64url_roundtrip_canonical():
    for n in range(0, 70):
        raw = bytes(range(n))
        assert b64url_decode(b64url_encode(raw)) == raw


@pytest.mark.parametrize("text,code", [
    ("AAAA=", "E_B64URL_PADDING"),
    ("AA==", "E_B64URL_PADDING"),
    ("+AAA", "E_B64URL_ALPHABET"),
    ("/AAA", "E_B64URL_ALPHABET"),
    ("AA A", "E_B64URL_ALPHABET"),
    ("AAAA\n", "E_B64URL_ALPHABET"),
    ("\tAAAA", "E_B64URL_ALPHABET"),
    ("AAA*", "E_B64URL_ALPHABET"),
    ("A", "E_B64URL_LENGTH"),
    ("AAAAA", "E_B64URL_LENGTH"),
    ("AB", "E_B64URL_NON_CANONICAL"),   # trailing bits non-zero (canonical is "AA")
    ("AAB", "E_B64URL_NON_CANONICAL"),  # canonical is "AAA"
])
def test_b64url_rejects_non_canonical(text, code):
    with pytest.raises(Base64UrlError) as exc:
        b64url_decode(text)
    assert exc.value.code == code


def test_b64url_rejects_non_string():
    with pytest.raises(Base64UrlError):
        b64url_decode(b"AAAA")  # type: ignore[arg-type]


def test_non_canonical_signature_base64url_rejected_with_code(tmp_path):
    signer = SignerKey.generate()
    payload = {"a": 1}
    sig = signer.sign_domain(b"dom:", payload)
    pub = b64url_encode(signer.public_bytes)
    ok, code, _ = verify_domain_signature_checked(domain_prefix=b"dom:", payload_obj=payload, signature_b64url=sig, public_key_b64url=pub)
    assert ok and code is None
    for bad, want in ((sig + "=", "E_B64URL_PADDING"), (sig[:10] + "+" + sig[11:], "E_B64URL_ALPHABET")):
        ok, code, _ = verify_domain_signature_checked(domain_prefix=b"dom:", payload_obj=payload, signature_b64url=bad, public_key_b64url=pub)
        assert not ok and code == want
    # non-canonical trailing bits in the signature encoding
    raw = bytearray(b64url_decode(sig))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    idx = alphabet.index(sig[-1])
    alt = None
    for j in range(64):
        cand = sig[:-1] + alphabet[j]
        if j != idx:
            try:
                b64url_decode(cand)
            except Base64UrlError as exc:
                if exc.code == "E_B64URL_NON_CANONICAL":
                    alt = cand
                    break
    assert alt is not None
    ok, code, _ = verify_domain_signature_checked(domain_prefix=b"dom:", payload_obj=payload, signature_b64url=alt, public_key_b64url=pub)
    assert not ok and code == "E_B64URL_NON_CANONICAL"
    del raw


def test_padded_public_key_in_bundle_rejected(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    pp = bundle / "public_key.json"
    pub = json.loads(pp.read_text())
    pub["public_key_b64url"] = pub["public_key_b64url"] + "="
    pp.write_text(json.dumps(pub))
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_B64URL_PADDING" in rep.check_codes


# --------------------------------------------------------------------------- 3. duplicate receipt_id

def _make_clean_bundle(tmp_path):
    signer = SignerKey.generate()
    writer = LocalImmutableHarnessWriter(tmp_path / "worm")

    def upstream(payload: dict) -> UpstreamResult:
        return UpstreamResult(
            status="ok",
            http_status=200,
            body={"id": "cmpl", "choices": [{"message": {"role": "assistant", "content": "step done"}}]},
        )

    gw = FlightRecorderGateway(
        session_id="sess-harden",
        signer=signer,
        anchor_writer=writer,
        upstream=upstream,
        checkpoint_every=2,
    )
    local_trace = []
    for i in range(1, 5):
        _, body, _ = gw.handle_chat_completion({"model": "qwen3.8-27b-idna", "step": i})
        rcpt = body["idemcore_receipt"]
        local_trace.append({
            "seq": rcpt["seq"],
            "request_digest": rcpt["request_digest"],
            "response_digest": rcpt["response_digest"],
            "receipt_sha256": body["idemcore_receipt_sha256"],
        })
    gw.close_session()
    return export_auditor_bundle(gateway=gw, local_trace=local_trace, output_dir=tmp_path / "bundle")


def _set_receipt_id(bundle: Path, n: int, value, *, drop: bool = False) -> None:
    rp = bundle / "receipts" / f"receipt-{n:04d}.json"
    obj = json.loads(rp.read_text())
    if drop:
        obj.pop("receipt_id", None)
    else:
        obj["receipt_id"] = value
    rp.write_text(json.dumps(obj, separators=(",", ":"), sort_keys=True))


def test_clean_bundle_has_unique_receipt_ids(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    rep = verify_bundle(bundle)
    assert rep.ok
    assert "E_DUPLICATE_RECEIPT_ID" not in rep.check_codes


def test_duplicate_receipt_id_same_session_rejected(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    first = json.loads((bundle / "receipts" / "receipt-0001.json").read_text())["receipt_id"]
    _set_receipt_id(bundle, 3, first)
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_DUPLICATE_RECEIPT_ID" in rep.check_codes


def test_duplicate_receipt_id_across_sessions_in_same_bundle_rejected(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    rp = bundle / "receipts" / "receipt-0002.json"
    obj = json.loads(rp.read_text())
    shared = obj["receipt_id"]
    obj["session_id"] = "sess-other"
    rp.write_text(json.dumps(obj, separators=(",", ":"), sort_keys=True))
    rp4 = bundle / "receipts" / "receipt-0004.json"
    obj4 = json.loads(rp4.read_text())
    obj4["receipt_id"] = shared
    obj4["session_id"] = "sess-third"
    rp4.write_text(json.dumps(obj4, separators=(",", ":"), sort_keys=True))
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_DUPLICATE_RECEIPT_ID" in rep.check_codes


@pytest.mark.parametrize("value", ["", " ", "\t", 7, True, None, ["x"], {"k": "v"}])
def test_duplicate_receipt_id_edge_variants_rejected(tmp_path, value):
    bundle = _make_clean_bundle(tmp_path)
    _set_receipt_id(bundle, 1, value)
    _set_receipt_id(bundle, 2, value)
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_DUPLICATE_RECEIPT_ID" in rep.check_codes


def test_duplicate_receipt_id_copied_receipt_file_rejected(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    shutil.copy(bundle / "receipts" / "receipt-0001.json", bundle / "receipts" / "receipt-0001-copy.json")
    rep = verify_bundle(bundle, check_manifest=False)
    assert not rep.ok
    assert "E_DUPLICATE_RECEIPT_ID" in rep.check_codes


def test_type_confusion_number_vs_string_is_not_duplicate(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    _set_receipt_id(bundle, 1, 7)
    _set_receipt_id(bundle, 2, "7")
    rep = verify_bundle(bundle, check_manifest=False)
    assert "E_DUPLICATE_RECEIPT_ID" not in rep.check_codes


def test_missing_receipt_id_is_not_treated_as_duplicate(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    _set_receipt_id(bundle, 1, None, drop=True)
    _set_receipt_id(bundle, 2, None, drop=True)
    rep = verify_bundle(bundle, check_manifest=False)
    assert "E_DUPLICATE_RECEIPT_ID" not in rep.check_codes


def test_duplicate_receipt_id_via_cli(tmp_path):
    bundle = _make_clean_bundle(tmp_path)
    first = json.loads((bundle / "receipts" / "receipt-0001.json").read_text())["receipt_id"]
    _set_receipt_id(bundle, 2, first)
    env = dict(os.environ, PYTHONPATH=str(SRC))
    proc = subprocess.run(
        [sys.executable, "-m", "idemcore_flight_recorder.verifier", str(bundle), "--no-manifest", "--json"],
        capture_output=True, text=True, env=env, timeout=60,
    )
    assert proc.returncode == 1
    assert "E_DUPLICATE_RECEIPT_ID" in json.loads(proc.stdout)["check_codes"]


def test_base64_std_alphabet_not_confused():
    # standard base64 of 0xfb 0xff uses '+' and '/', which are not base64url.
    std = base64.b64encode(b"\xfb\xff").decode()
    assert "+" in std or "/" in std
    with pytest.raises(Base64UrlError):
        b64url_decode(std.rstrip("="))
