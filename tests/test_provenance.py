import base64
import hashlib
import json

import pytest

from stark import provenance as p

DIGEST = hashlib.sha256(b"stark binary").hexdigest()


def der_with(*uris, issuer=True):
    """A stand-in for a Fulcio certificate: just the DER string fields the checker reads."""
    out = b"\x30\x82\x02\x00junk"
    for u in uris:
        b = u.encode()
        out += (b"\x86" + bytes([len(b)]) if len(b) < 128 else b"\x86\x81" + bytes([len(b)])) + b
    if issuer:
        out += b"\x0c" + bytes([len(p.ISSUER)]) + p.ISSUER.encode()
    return out + b"\x30\x00"


def bundle(uri, digests=(DIGEST,), chain=False, issuer=True):
    raw = base64.b64encode(der_with(uri, issuer=issuer)).decode()
    vm = {"x509CertificateChain": {"certificates": [{"rawBytes": raw}]}} if chain else {"certificate": {"rawBytes": raw}}
    stmt = {"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "f", "digest": {"sha256": d}} for d in digests]}
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": vm,
            "dsseEnvelope": {"payload": base64.b64encode(json.dumps(stmt).encode()).decode()}}


GOOD = p.SIGNER_PREFIX + "v0.5.1"


def test_check_bundle_accepts_release_workflow_tag():
    assert p.check_bundle(bundle(GOOD), DIGEST) == "v0.5.1"
    assert p.check_bundle(bundle(GOOD, chain=True), DIGEST, version="0.5.1") == "v0.5.1"


@pytest.mark.parametrize("uri,reason", [
    ("https://github.com/evil/stark/.github/workflows/release.yml@refs/tags/v0.5.1", "not signed"),
    ("https://github.com/HuntsmanSec/stark/.github/workflows/ci.yml@refs/tags/v0.5.1", "not signed"),
    (p.SIGNER_PREFIX.replace("refs/tags/", "refs/heads/") + "main", "not signed"),
    (p.SIGNER_PREFIX + "v0.5.10", "not v0.5.1"),
])
def test_check_bundle_rejects_other_identities(uri, reason):
    with pytest.raises(ValueError, match=reason):
        p.check_bundle(bundle(uri), DIGEST, version="0.5.1")


def test_check_bundle_needs_digest_and_issuer():
    with pytest.raises(ValueError, match="does not cover"):
        p.check_bundle(bundle(GOOD, digests=("0" * 64,)), DIGEST)
    with pytest.raises(ValueError, match="GitHub Actions"):
        p.check_bundle(bundle(GOOD, issuer=False), DIGEST)


def snappy_compress_literals(data: bytes) -> bytes:
    n, hdr = len(data), bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        hdr.append(b | (0x80 if n else 0))
        if not n:
            break
    out = bytes(hdr)
    for i in range(0, len(data), 60):
        chunk = data[i:i + 60]
        out += bytes([(len(chunk) - 1) << 2]) + chunk
    return out


def test_snappy_literals_and_overlapping_copies():
    data = json.dumps(bundle(GOOD)).encode()
    assert p.snappy_decompress(snappy_compress_literals(data)) == data
    # "ab" then a 1-byte-offset copy of length 6 at offset 2 -> "abababab"
    assert p.snappy_decompress(bytes([8, 1 << 2]) + b"ab" + bytes([((6 - 4) << 2) | 1, 2])) == b"abababab"
    with pytest.raises(ValueError):
        p.snappy_decompress(bytes([5, 0]) + b"a")


class Resp:
    def __init__(self, status, payload=None, content=b"", ctype="application/json"):
        self.status_code, self._p, self.content, self.headers = status, payload, content, {"Content-Type": ctype}

    def json(self):
        return self._p


class Sess:
    def __init__(self, routes):
        self.routes, self.urls = routes, []

    def get(self, url, **kw):
        self.urls.append(url)
        for k, v in self.routes.items():
            if k in url:
                return v
        return Resp(404)


def test_verify_file_inline_and_snappy_bundles(tmp_path):
    f = tmp_path / "stark-linux-x64"
    f.write_bytes(b"stark binary")
    inline = Sess({"/attestations/": Resp(200, {"attestations": [{"bundle": bundle(GOOD)}]})})
    res = p.verify_file(f, version="0.5.1", session=inline, use_gh=False)
    assert res["release"] == "v0.5.1" and res["method"] == "github-record" and res["sha256"] == DIGEST
    assert inline.urls[0].endswith(f"/repos/HuntsmanSec/stark/attestations/sha256:{DIGEST}")
    stored = Sess({"/attestations/": Resp(200, {"attestations": [{"bundle": None, "bundle_url": "https://blob/x.json.sn"}]}),
                   "blob/": Resp(200, content=snappy_compress_literals(json.dumps(bundle(GOOD)).encode()),
                                 ctype="application/x-snappy")})
    assert p.verify_file(f, session=stored, use_gh=False)["release"] == "v0.5.1"


def test_verify_file_rejects_unknown_or_foreign_files(tmp_path):
    f = tmp_path / "x"
    f.write_bytes(b"stark binary")
    with pytest.raises(p.ProvenanceError, match="no signed build record"):
        p.verify_file(f, session=Sess({}), use_gh=False)
    foreign = Sess({"/attestations/": Resp(200, {"attestations": [
        {"bundle": bundle("https://github.com/evil/x/.github/workflows/release.yml@refs/tags/v0.5.1")}]})})
    with pytest.raises(p.ProvenanceError, match="rejected"):
        p.verify_file(f, session=foreign, use_gh=False)
    with pytest.raises(p.ProvenanceError, match="rate limit"):
        p.verify_file(f, session=Sess({"/attestations/": Resp(403)}), use_gh=False)


def test_update_binary_discards_unsigned_download(tmp_path, monkeypatch):
    import requests

    from stark import maintenance as m
    exe = tmp_path / "stark"
    exe.write_bytes(b"old program")
    monkeypatch.setattr(m.sys, "executable", str(exe))
    monkeypatch.setattr(m, "binary_asset_name", lambda: "stark-linux-x64")
    new_bytes = b"new program"
    digest = hashlib.sha256(new_bytes).hexdigest()

    class R:
        def __init__(self, text="", content=b""):
            self.text, self._c = text, content

        def raise_for_status(self):
            pass

        def iter_content(self, n):
            yield self._c

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_get(url, **kw):
        if url.endswith("SHA256SUMS.txt"):
            return R(text=f"{digest}  stark-linux-x64\n")
        return R(content=new_bytes)

    monkeypatch.setattr(requests, "get", fake_get)
    rel = {"version": "0.5.1", "url": "u", "assets": {"stark-linux-x64": "https://x/stark-linux-x64",
                                                       "SHA256SUMS.txt": "https://x/SHA256SUMS.txt"}}

    def reject(*a, **k):
        raise p.ProvenanceError("no signed build record exists for this file")

    monkeypatch.setattr(p, "verify_file", reject)
    with pytest.raises(RuntimeError, match="Signature check failed"):
        m.update_binary(rel, log=lambda *_: None)
    assert exe.read_bytes() == b"old program" and not (tmp_path / "stark.new").exists()

    monkeypatch.setattr(p, "verify_file", lambda *a, **k: {"release": "v0.5.1", "method": "github-record"})
    m.update_binary(rel, log=lambda *_: None)
    assert exe.read_bytes() == new_bytes


def test_cli_verify_reports_each_file(tmp_path, monkeypatch, capsys):
    from stark.cli import main
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_bytes(b"g")
    bad.write_bytes(b"b")

    def fake(path, version=None, use_gh=True):
        if path.name == "bad":
            raise p.ProvenanceError("no signed build record exists for this file")
        return {"release": "v0.5.1", "sha256": "ab" * 32, "method": "github-record"}

    monkeypatch.setattr(p, "verify_file", fake)
    assert main(["verify", str(good)]) == 0
    assert main(["verify", str(good), str(bad)]) == 1
    out = capsys.readouterr().out
    assert "good: genuine S.T.A.R.K v0.5.1 release file" in out and "bad: NOT VERIFIED" in out
