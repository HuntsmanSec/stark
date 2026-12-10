"""Check that a S.T.A.R.K download was built and signed by this project's release workflow.

Every release file is signed with Sigstore by ``.github/workflows/release.yml`` (GitHub artifact
attestations). GitHub keeps the signed build record for each file's SHA-256 under this repository,
and only workflows of this repository that are given attestation permission can store one.

``verify_file`` looks up that record over HTTPS and checks that it:

* names the exact SHA-256 of the file, and
* was signed by the release workflow of this repository, for a release tag
  (``https://github.com/HuntsmanSec/stark/.github/workflows/release.yml@refs/tags/vX.Y.Z``),
  with GitHub Actions as the identity issuer.

When the GitHub CLI is installed and signed in, ``gh attestation verify`` also checks the
Sigstore signature, certificate chain and transparency log entry cryptographically. Without
it, the check relies on GitHub's record fetched over HTTPS: that detects a file that was swapped,
modified after the build or built anywhere else, but does not check the signature itself.
``method`` in the result says which check ran.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

REPO = "HuntsmanSec/stark"
WORKFLOW = f"{REPO}/.github/workflows/release.yml"
SIGNER_PREFIX = f"https://github.com/{WORKFLOW}@refs/tags/"
ISSUER = "https://token.actions.githubusercontent.com"
ATTESTATIONS_API = f"https://api.github.com/repos/{REPO}/attestations/sha256:{{digest}}"
_STRING_TAGS = (0x86, 0x0C, 0x16)  # [6] IA5String (SAN URI), UTF8String, IA5String
_TAG = re.compile(r"v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")


class ProvenanceError(RuntimeError):
    """The file has no valid signed build record from the S.T.A.R.K release workflow."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ snappy
def snappy_decompress(buf: bytes) -> bytes:
    """Decode a raw Snappy block (GitHub serves stored attestation bundles this way)."""
    i = shift = size = 0
    while True:
        if i >= len(buf):
            raise ValueError("truncated snappy header")
        b = buf[i]
        i += 1
        size |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            break
    out = bytearray()
    while i < len(buf):
        tag = buf[i]
        i += 1
        kind = tag & 3
        if kind == 0:  # literal
            n = tag >> 2
            if n >= 60:
                extra = n - 59
                n = int.from_bytes(buf[i:i + extra], "little")
                i += extra
            n += 1
            if i + n > len(buf):
                raise ValueError("truncated snappy literal")
            out += buf[i:i + n]
            i += n
            continue
        if kind == 1:
            n = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | buf[i]
            i += 1
        elif kind == 2:
            n = (tag >> 2) + 1
            off = int.from_bytes(buf[i:i + 2], "little")
            i += 2
        else:
            n = (tag >> 2) + 1
            off = int.from_bytes(buf[i:i + 4], "little")
            i += 4
        if off == 0 or off > len(out):
            raise ValueError("bad snappy copy offset")
        start = len(out) - off
        for k in range(n):  # copies may overlap their own output
            out.append(out[start + k])
    if len(out) != size:
        raise ValueError("snappy length mismatch")
    return bytes(out)


# ------------------------------------------------------------------ bundles
def _der_strings(der: bytes, prefix: bytes) -> Iterator[str]:
    """Strings in a DER certificate that start with ``prefix``, read with their exact length.

    Fulcio puts the workflow identity in the SubjectAltName URI ([6] IA5String, tag 0x86) and
    in its own extensions (UTF8String, tag 0x0c). Reading the length byte means a longer value
    (``…@refs/tags/v0.5.10``) can never match a shorter one (``…@refs/tags/v0.5.1``)."""
    start = 0
    while True:
        idx = der.find(prefix, start)
        if idx < 0:
            return
        start = idx + 1
        if idx < 2:
            continue
        n = der[idx - 1]
        if der[idx - 2] in _STRING_TAGS and n < 0x80:
            pass  # short-form length
        elif der[idx - 2] == 0x81 and idx >= 3 and der[idx - 3] in _STRING_TAGS and n >= 0x80:
            pass  # long-form length 128-255: tag, 0x81, length
        else:
            continue
        value = der[idx:idx + n]
        try:
            yield value.decode("ascii")
        except UnicodeDecodeError:
            continue


def _certificate(bundle: Dict[str, Any]) -> bytes:
    vm = bundle.get("verificationMaterial") or {}
    raw = (vm.get("certificate") or {}).get("rawBytes")
    if not raw:
        chain = (vm.get("x509CertificateChain") or {}).get("certificates") or []
        raw = chain[0].get("rawBytes") if chain else None
    if not raw:
        raise ValueError("bundle has no signing certificate")
    return base64.b64decode(raw)


def check_bundle(bundle: Dict[str, Any], digest: str, version: Optional[str] = None) -> str:
    """Return the release tag the bundle was signed for, or raise ValueError."""
    der = _certificate(bundle)
    tags = []
    for uri in _der_strings(der, SIGNER_PREFIX.encode()):
        tag = uri[len(SIGNER_PREFIX):]
        if _TAG.fullmatch(tag):
            tags.append(tag)
    if not tags:
        raise ValueError("not signed by the S.T.A.R.K release workflow")
    if ISSUER.encode() not in der:
        raise ValueError("signing identity was not issued by GitHub Actions")
    tag = tags[0]
    if version and tag != f"v{version.lstrip('v')}":
        raise ValueError(f"signed for release {tag}, not v{version.lstrip('v')}")
    payload = (bundle.get("dsseEnvelope") or {}).get("payload")
    if not payload:
        raise ValueError("bundle has no signed statement")
    statement = json.loads(base64.b64decode(payload))
    subjects = [str((s.get("digest") or {}).get("sha256", "")).lower() for s in statement.get("subject") or []]
    if digest.lower() not in subjects:
        raise ValueError("the signed statement does not cover this file")
    return tag


def fetch_bundles(digest: str, session=None, timeout: float = 30) -> List[Dict[str, Any]]:
    import requests
    s = session or requests
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    r = s.get(ATTESTATIONS_API.format(digest=digest), headers=headers, timeout=timeout)
    if r.status_code == 404:
        return []
    if r.status_code in (403, 429):
        raise ProvenanceError("GitHub's API rate limit was reached; try again in an hour")
    if r.status_code != 200:
        raise ProvenanceError(f"GitHub returned HTTP {r.status_code} when looking up the signed build record")
    bundles = []
    for att in (r.json() or {}).get("attestations") or []:
        if att.get("bundle"):
            bundles.append(att["bundle"])
        elif att.get("bundle_url"):
            br = s.get(att["bundle_url"], timeout=timeout)
            if br.status_code != 200:
                continue
            data = br.content
            if "snappy" in (br.headers.get("Content-Type") or "") or not data.lstrip().startswith(b"{"):
                data = snappy_decompress(data)
            bundles.append(json.loads(data))
    return bundles


def _gh_verify(path: Path) -> Optional[str]:
    """Full Sigstore verification with the GitHub CLI, when it is installed and signed in.

    Returns None when gh can't be used, raises ProvenanceError when gh rejects the file."""
    gh = shutil.which("gh")
    if not gh:
        return None
    try:
        if subprocess.run([gh, "auth", "status"], capture_output=True, timeout=20).returncode != 0:
            return None
        r = subprocess.run([gh, "attestation", "verify", str(path), "--repo", REPO, "--signer-workflow", WORKFLOW],
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode == 0:
        return "sigstore"
    err = (r.stderr or r.stdout or "").strip().splitlines()
    if any("unknown flag" in ln or "unknown command" in ln for ln in err):
        return None  # an old GitHub CLI without attestation support
    raise ProvenanceError("Sigstore verification failed: " + (err[-1] if err else f"gh exited {r.returncode}"))


def verify_file(path: Path, version: Optional[str] = None, digest: Optional[str] = None,
                session=None, use_gh: bool = True) -> Dict[str, Any]:
    """Verify a downloaded S.T.A.R.K file. Raises ProvenanceError if it can't be trusted."""
    path = Path(path)
    digest = (digest or sha256_file(path)).lower()
    try:
        bundles = fetch_bundles(digest, session=session)
    except ProvenanceError:
        raise
    except Exception as exc:  # noqa: BLE001 - network errors, bad JSON, bad snappy data
        raise ProvenanceError(f"could not look up the signed build record: {exc.__class__.__name__}") from None
    if not bundles:
        raise ProvenanceError("no signed build record exists for this file: it was not built by the "
                              "S.T.A.R.K release workflow, or it was modified after the build. (Releases "
                              "before v0.5.1 were not signed; check those against SHA256SUMS.txt)")
    reasons = []
    tag = None
    for b in bundles:
        try:
            tag = check_bundle(b, digest, version)
            break
        except (ValueError, KeyError, TypeError) as exc:
            reasons.append(str(exc))
    if not tag:
        raise ProvenanceError("signed build record rejected: " + "; ".join(dict.fromkeys(reasons)))
    method = (_gh_verify(path) if use_gh else None) or "github-record"
    return {"sha256": digest, "release": tag, "workflow": f"{SIGNER_PREFIX}{tag}", "method": method}


METHOD_TEXT = {
    "sigstore": "Sigstore signature, certificate and transparency log verified with the GitHub CLI",
    "github-record": "GitHub's signed build record checked (install the GitHub CLI and sign in for full "
                     "Sigstore signature verification)",
}
