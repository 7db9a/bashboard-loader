#!/usr/bin/env python3
"""The loader's release helper (standard library only).

Default (backward-compatible) sync mode:
    python3 -I tools/hashes.py [--pin PATH]

Phase 1 supply-chain subcommands:
    python3 -I tools/hashes.py keygen --out PATH [--force] [--allow-in-repo]
    python3 -I tools/hashes.py manifest [--out PATH] [--built ISO8601] [--commit HEX] [--url URL] [--sync]
    python3 -I tools/hashes.py sign --manifest PATH --key PATH [--out PATH]
                                    [--slhdsa-key PATH] [--slhdsa-out PATH] [--slhdsa-module PATH]
                                    [--pin PATH]
    python3 -I tools/hashes.py verify --manifest PATH --sig PATH --pubkey KEY_OR_FILE [...]
                                      [--slhdsa-sig PATH] [--slhdsa-pubkey KEY_OR_FILE ...]
                                      [--slhdsa-module PATH] [--root DIR]
                                      [--expected-version VER] [--min-version VER]
                                      [--expected-manifest-sha256 HEX]
    python3 -I tools/hashes.py stage --out DIR --manifest PATH --sig PATH [--pubkey KEY_OR_FILE ...]
                                     [--slhdsa-sig PATH] [--slhdsa-pubkey KEY_OR_FILE ...]
                                     [--slhdsa-module PATH] [--root DIR]
                                     [--include-headers] [--include-tests]
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CACHED_FILES = [
    "index.html",
    "loader.js",
    "loader.css",
    "frame.html",
    "manifest.webmanifest",
    "icon.svg",
]
LIVE_FILES = [
    "index.html",
    "loader.js",
    "loader.css",
    "frame.html",
    "sw.js",
    "manifest.webmanifest",
    "icon.svg",
]
TEST_FILES = ["test/index.html", "test/test.js"]
FILES = LIVE_FILES + TEST_FILES
URL = "https://loader.bashboard.org"

MANIFEST_SCHEMA = 1
SIG_SCHEMA = 1
ED25519_DOMAIN = "bashboard-loader-release-v1"
ED25519_DOMAIN_PREFIX = b"bashboard-loader-release-v1\x00"
SLHDSA_NAMESPACE = "bashboard-loader-release"
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


# ---------------------------------------------------------------- Pure-Python RFC 8032 Ed25519

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    if (v * x * x - u) % _P != 0:
        x = (x * _I) % _P
        if (v * x * x - u) % _P != 0:
            return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _ed_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    e = (h - ((x1 + y1) * (x1 + y1)) % _P) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalarmult(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    q = _IDENTITY
    addend = p
    while e > 0:
        if e & 1:
            q = _ed_add(q, addend)
        addend = _ed_double(addend)
        e >>= 1
    return q


def _ed_encode(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decode(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y_raw = int.from_bytes(b, "little")
    sign = y_raw >> 255
    y = y_raw & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _ed_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode(_ed_scalarmult(_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pk = _ed_encode(_ed_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    r_bytes = _ed_encode(_ed_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pk + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """Strict RFC 8032 Ed25519 verification (canonical A/R, S < L, exact [S]B == R + [k]A)."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    if sig[63] & 0xE0:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    a_pt = _ed_decode(pk)
    if a_pt is None:
        return False
    r_pt = _ed_decode(sig[:32])
    if r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _L
    lhs = _ed_scalarmult(_B, s)
    rhs = _ed_add(r_pt, _ed_scalarmult(a_pt, k))
    return _ed_equal(lhs, rhs)


def ed25519_key_id(pk: bytes) -> str:
    if len(pk) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(pk).hexdigest()[:16]


# ---------------------------------------------------------------- Helpers

def parse_semver(ver: str) -> tuple[int, int, int]:
    m = SEMVER_RE.fullmatch(ver)
    if not m:
        raise ValueError(f"invalid strict semver: {ver!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_safe_relpath(name: str) -> bool:
    if not isinstance(name, str) or not name or name.startswith("/") or "\\" in name:
        return False
    if any(ch in name for ch in ("\x00", "?", "#", "\r", "\n")):
        return False
    parts = name.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def read_regular_bytes(path: Path, max_bytes: int = 8 * 1024 * 1024) -> bytes:
    with open(path, "rb", opener=lambda n, fl: os.open(n, fl | os.O_NOFOLLOW)) as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"{path} exceeds {max_bytes} bytes")
        return data


def write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as td:
        tmp = Path(td) / path.name
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, path)


def read(name: str, root: Path = ROOT) -> bytes:
    return read_regular_bytes(root / name)


def version(name: str, root: Path = ROOT) -> str:
    m = re.search(r'const VERSION = "([^"]+)";', read(name, root).decode("utf-8"))
    if not m:
        raise SystemExit(f"{name}: no VERSION")
    ver = m.group(1)
    try:
        parse_semver(ver)
    except ValueError as exc:
        raise SystemExit(f"{name}: {exc}") from exc
    return ver


def canonical_manifest_bytes(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def json_loads_strict(text: str) -> Any:
    """Parse JSON while rejecting duplicate keys in any object."""
    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=_no_dups)


def load_slhdsa_module(explicit_path: str | None = None) -> Any:
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_repo = os.environ.get("BASHBOARD_REPO", "").strip()
    if env_repo:
        candidates.append(Path(env_repo) / "srv" / "slh_dsa.py")
    parent = ROOT.parent
    candidates.append(parent / "bashboard" / "srv" / "slh_dsa.py")
    if ROOT.name.startswith("bashboard-loader-"):
        suffix = ROOT.name[len("bashboard-loader-"):]
        candidates.append(parent / f"bashboard-{suffix}" / "srv" / "slh_dsa.py")
    for cand in candidates:
        if cand.is_file():
            spec = importlib.util.spec_from_file_location("bashboard_slh_dsa", str(cand))
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = mod
                spec.loader.exec_module(mod)
                return mod
    raise SystemExit("unable to locate srv/slh_dsa.py (pass --slhdsa-module PATH or set BASHBOARD_REPO)")


def parse_ed25519_pubkey_arg(val: str) -> bytes:
    p = Path(val)
    if p.exists():
        raw = read_regular_bytes(p, 8192).decode("utf-8").strip()
        if raw.startswith("{"):
            doc = json.loads(raw)
            if not isinstance(doc, dict) or not isinstance(doc.get("pubkey"), str):
                raise ValueError(f"{val}: invalid Ed25519 pubkey JSON")
            b64_val = doc["pubkey"]
        else:
            b64_val = raw.split()[-1] if raw else ""
    else:
        b64_val = val.strip()
    pk = base64.b64decode(b64_val, validate=True)
    if len(pk) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(pk)}")
    return pk


def parse_slhdsa_pubkey_arg(val: str, slh_mod: Any) -> list[bytes]:
    p = Path(val)
    if p.exists():
        text = read_regular_bytes(p, 65536).decode("utf-8").strip()
        from_allowed = slh_mod.parse_slh_allowed_signers(text, namespace=SLHDSA_NAMESPACE)
        if from_allowed:
            return from_allowed
        keys: list[bytes] = []
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            token = parts[1] if len(parts) >= 2 and parts[0] == slh_mod.RELEASE_ALG else parts[0]
            pk = base64.b64decode(token, validate=True)
            if len(pk) != slh_mod.SLH_DSA_SHA2_256S.pk_len:
                raise ValueError(f"{val}: invalid SLH-DSA-SHA2-256s public key length")
            keys.append(pk)
        if not keys:
            raise ValueError(f"{val}: no SLH-DSA-SHA2-256s public keys found")
        return keys
    pk = base64.b64decode(val.strip(), validate=True)
    if len(pk) != slh_mod.SLH_DSA_SHA2_256S.pk_len:
        raise ValueError("SLH-DSA-SHA2-256s public key must be 64 bytes")
    return [pk]


def load_ed25519_private_key(path: Path) -> tuple[bytes, bytes]:
    with open(path, "rb", opener=lambda n, fl: os.open(n, fl | os.O_NOFOLLOW | os.O_NONBLOCK)) as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Ed25519 private key must be a regular file")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise ValueError("Ed25519 private key must not be group- or world-accessible (chmod 0600)")
        raw = fh.read(4097)
        if len(raw) > 4096:
            raise ValueError("Ed25519 private key file is too large")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("alg") != "ed25519" or not isinstance(doc.get("seed"), str):
        raise ValueError("invalid Ed25519 private key JSON")
    seed = base64.b64decode(doc["seed"], validate=True)
    if len(seed) != 32:
        raise ValueError("invalid Ed25519 seed length")
    pk = ed25519_public_key(seed)
    if "pubkey" in doc:
        declared = base64.b64decode(doc["pubkey"], validate=True)
        if not hmac.compare_digest(pk, declared):
            raise ValueError("Ed25519 private key pubkey mismatch")
    return seed, pk


def inside_git_worktree(path: Path) -> bool:
    cur = path.resolve().parent
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return True
    return False


# ---------------------------------------------------------------- Sync asset pipeline

def sync_assets(root: Path = ROOT) -> tuple[str, dict[str, str]]:
    """Zero-circularity asset pipeline:
    1. Verify loader.js and sw.js have identical strict semver VERSION.
    2. Update integrity="sha256-..." for loader.js and loader.css in index.html.
    3. Compute SHA-256 of the 6 cached files and update FILE_HASHES in sw.js (if present).
    4. Compute SHA-256 of all 7 live files + 2 test files.
    5. Update README.md hash table and Version X.Y.Z line.
    """
    ver = version("loader.js", root)
    sw_ver = version("sw.js", root)
    if sw_ver != ver:
        raise SystemExit(f"loader.js says {ver}, sw.js says {sw_ver}: bump both")

    # Step 2: update SRI in index.html
    html = read("index.html", root).decode("utf-8")
    for f in ("loader.js", "loader.css"):
        sri = "sha256-" + base64.b64encode(hashlib.sha256(read(f, root)).digest()).decode("ascii")
        html, n = re.subn(r'("%s" integrity=")[^"]*' % re.escape(f), r"\g<1>" + sri, html)
        if n != 1:
            raise SystemExit(f"index.html: no integrity attribute for {f}")
    (root / "index.html").write_text(html, encoding="utf-8")

    # Step 3: update FILE_HASHES in sw.js (zero circularity: sw.js hashes only the 6 cached files)
    sw_text = read("sw.js", root).decode("utf-8")
    cached_hashes = {f: hashlib.sha256(read(f, root)).hexdigest() for f in CACHED_FILES}
    if re.search(r"const FILE_HASHES\s*=", sw_text):
        formatted = json.dumps(cached_hashes, sort_keys=True, separators=(", ", ": "), ensure_ascii=True)
        sw_new, n = re.subn(
            r"const FILE_HASHES\s*=\s*\{[^;]*\};",
            lambda _m: f"const FILE_HASHES = {formatted};",
            sw_text,
            count=1,
            flags=re.S,
        )
        if n != 1:
            raise SystemExit("sw.js: failed to update FILE_HASHES")
        (root / "sw.js").write_text(sw_new, encoding="utf-8")

    # Step 4: hash all 7 live files + 2 test files
    hashes = {f: hashlib.sha256(read(f, root)).hexdigest() for f in FILES}

    # Step 5: update README.md
    readme = (root / "README.md").read_text(encoding="utf-8")
    table = "| File | SHA-256 |\n| --- | --- |\n" + "".join(f"| `{f}` | `{h}` |\n" for f, h in hashes.items())
    readme, n = re.subn(
        r"<!-- hashes -->.*?<!-- /hashes -->",
        lambda _m: "<!-- hashes -->\n" + table + "<!-- /hashes -->",
        readme,
        flags=re.S,
    )
    readme, v = re.subn(r"^Version \d+(?:\.\d+)*", "Version " + ver, readme, count=1, flags=re.M)
    if n != 1 or v != 1:
        raise SystemExit("README.md: no hashes table or Version line")
    (root / "README.md").write_text(readme, encoding="utf-8")
    return ver, hashes


def git_head_commit(root: Path = ROOT) -> str:
    r = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"unable to read git HEAD commit: {r.stderr.strip()}")
    commit = r.stdout.strip().lower()
    if not HEX40_RE.fullmatch(commit):
        raise SystemExit(f"unexpected git commit hash: {commit!r}")
    return commit


def build_manifest(
    root: Path = ROOT,
    *,
    built: str | None = None,
    commit: str | None = None,
    url: str = URL,
) -> tuple[dict[str, Any], bytes]:
    ver = version("loader.js", root)
    if version("sw.js", root) != ver:
        raise SystemExit("loader.js and sw.js VERSION mismatch")
    if commit is None:
        commit = git_head_commit(root)
    else:
        commit = commit.strip().lower()
        if not HEX40_RE.fullmatch(commit):
            raise SystemExit(f"invalid --commit (expected 40 lowercase hex chars): {commit!r}")
    if built is None:
        epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        if epoch:
            dt = datetime.datetime.fromtimestamp(int(epoch), tz=datetime.timezone.utc)
        else:
            dt = datetime.datetime.now(tz=datetime.timezone.utc)
        built = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    elif not ISO_UTC_RE.fullmatch(built):
        raise SystemExit(f"invalid --built timestamp (expected YYYY-MM-DDTHH:MM:SSZ): {built!r}")
    live = {f: hashlib.sha256(read(f, root)).hexdigest() for f in LIVE_FILES}
    # Optional KEM asset is signed and staged alongside the shell when supplied.
    # Keep it out of CACHED_FILES and the browser's Mode 1 update fetch list.
    wasm = root / "pq-kem.wasm"
    if wasm.exists() or wasm.is_symlink():
        digest = hashlib.sha256(read_regular_bytes(wasm)).hexdigest()
        loader = read("loader.js", root).decode("utf-8")
        if not re.search(rf'^const MODE2_WASM_SHA256 = "{digest}";$', loader, re.MULTILINE):
            raise ValueError("pq-kem.wasm does not match the loader pin")
        live[wasm.name] = digest
    tests = {f: hashlib.sha256(read(f, root)).hexdigest() for f in TEST_FILES}
    doc: dict[str, Any] = {
        "built": built,
        "commit": commit,
        "files": live,
        "schema": MANIFEST_SCHEMA,
        "test_files": tests,
        "url": url.rstrip("/"),
        "version": ver,
        "versioned_path": f"/v/{ver}",
    }
    return doc, canonical_manifest_bytes(doc)


def validate_manifest_doc(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("manifest must be a JSON object")
    if doc.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"unsupported manifest schema: {doc.get('schema')!r}")
    ver = doc.get("version")
    if not isinstance(ver, str):
        raise ValueError("manifest missing version")
    parse_semver(ver)
    vpath = doc.get("versioned_path")
    if vpath != f"/v/{ver}":
        raise ValueError(f"manifest versioned_path mismatch: {vpath!r} != '/v/{ver}'")
    commit = doc.get("commit")
    if not isinstance(commit, str) or not HEX40_RE.fullmatch(commit):
        raise ValueError("manifest has invalid commit")
    built = doc.get("built")
    if not isinstance(built, str) or not ISO_UTC_RE.fullmatch(built):
        raise ValueError("manifest has invalid built timestamp")
    url = doc.get("url")
    if not isinstance(url, str) or not (url.startswith("https://") or url.startswith("http://")):
        raise ValueError("manifest has invalid url")
    files = doc.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("manifest missing files map")
    for name, digest in files.items():
        if not is_safe_relpath(name):
            raise ValueError(f"unsafe manifest filename: {name!r}")
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise ValueError(f"invalid SHA-256 for {name!r}")
    for req_file in LIVE_FILES:
        if req_file not in files:
            raise ValueError(f"manifest missing required live file: {req_file}")
    test_files = doc.get("test_files")
    if test_files is not None:
        if not isinstance(test_files, dict):
            raise ValueError("manifest test_files must be a JSON object")
        for name, digest in test_files.items():
            if not is_safe_relpath(name):
                raise ValueError(f"unsafe test filename: {name!r}")
            if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
                raise ValueError(f"invalid SHA-256 for test file {name!r}")
    return doc


def sign_manifest_bytes(
    manifest_bytes: bytes,
    seed: bytes,
) -> dict[str, Any]:
    doc = validate_manifest_doc(json_loads_strict(manifest_bytes.decode("utf-8")))
    _ = doc
    pk = ed25519_public_key(seed)
    sig = ed25519_sign(seed, ED25519_DOMAIN_PREFIX + manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    return {
        "alg": "ed25519",
        "domain": ED25519_DOMAIN,
        "key_id": ed25519_key_id(pk),
        "manifest_sha256": manifest_sha,
        "pubkey": base64.b64encode(pk).decode("ascii"),
        "schema": SIG_SCHEMA,
        "sig": base64.b64encode(sig).decode("ascii"),
    }


def verify_manifest_bytes(
    manifest_bytes: bytes,
    sig_bytes: bytes,
    trusted_ed25519_pks: list[bytes],
    *,
    expected_version: str | None = None,
    min_version: str | None = None,
    expected_manifest_sha256: str | None = None,
    slhdsa_sig_bytes: bytes | None = None,
    trusted_slhdsa_pks: list[bytes] | None = None,
    slh_mod: Any = None,
    root: Path | None = None,
) -> dict[str, Any]:
    if not trusted_ed25519_pks:
        raise ValueError("at least one trusted Ed25519 public key is required")
    got_sha = hashlib.sha256(manifest_bytes).hexdigest()
    if expected_manifest_sha256 is not None:
        want_sha = expected_manifest_sha256.strip().lower()
        if not hmac.compare_digest(got_sha, want_sha):
            raise ValueError(f"manifest SHA-256 mismatch: got {got_sha}, expected {want_sha}")
    sig_doc = json_loads_strict(sig_bytes.decode("utf-8"))
    if not isinstance(sig_doc, dict):
        raise ValueError("signature file must be a JSON object")
    if sig_doc.get("schema") != SIG_SCHEMA:
        raise ValueError(f"unsupported signature schema: {sig_doc.get('schema')!r}")
    if sig_doc.get("alg") != "ed25519":
        raise ValueError(f"unsupported signature alg: {sig_doc.get('alg')!r}")
    if sig_doc.get("domain") != ED25519_DOMAIN:
        raise ValueError(f"unexpected signature domain: {sig_doc.get('domain')!r}")
    if sig_doc.get("manifest_sha256") != got_sha:
        raise ValueError("signature manifest_sha256 does not match release.json bytes")
    pk_b64 = sig_doc.get("pubkey")
    sig_b64 = sig_doc.get("sig")
    if not isinstance(pk_b64, str) or not isinstance(sig_b64, str):
        raise ValueError("signature missing pubkey or sig")
    pk = base64.b64decode(pk_b64, validate=True)
    sig = base64.b64decode(sig_b64, validate=True)
    if len(pk) != 32 or len(sig) != 64:
        raise ValueError("invalid Ed25519 pubkey or signature length")
    if base64.b64encode(pk).decode("ascii") != pk_b64 or base64.b64encode(sig).decode("ascii") != sig_b64:
        raise ValueError("non-canonical base64 in signature file")
    if not any(hmac.compare_digest(pk, cand) for cand in trusted_ed25519_pks):
        raise ValueError("release signing key is not in trusted pubkey set")
    key_id = ed25519_key_id(pk)
    if sig_doc.get("key_id") != key_id:
        raise ValueError("signature key_id does not match pubkey")
    if not ed25519_verify(pk, ED25519_DOMAIN_PREFIX + manifest_bytes, sig):
        raise ValueError("Ed25519 signature verification failed")

    # Optional/required SLH-DSA-SHA2-256s dual signature check (fail-closed anti-downgrade!)
    slh_fp: str | None = None
    if trusted_slhdsa_pks:
        if slhdsa_sig_bytes is None:
            raise ValueError("SLH-DSA pubkey configured but release.json.slhdsa.sig is missing")
        if slh_mod is None:
            slh_mod = load_slhdsa_module()
        matched_slh_pk = slh_mod.verify_detached(
            manifest_bytes,
            slhdsa_sig_bytes,
            trusted_slhdsa_pks,
            namespace=SLHDSA_NAMESPACE,
        )
        slh_fp = slh_mod.pk_fingerprint(matched_slh_pk)

    doc = validate_manifest_doc(json_loads_strict(manifest_bytes.decode("utf-8")))
    ver = doc["version"]
    if expected_version is not None and ver != expected_version:
        raise ValueError(f"manifest version {ver!r} != expected {expected_version!r}")
    if min_version is not None and parse_semver(ver) < parse_semver(min_version):
        raise ValueError(f"manifest version {ver!r} is a downgrade below {min_version!r}")

    if root is not None:
        for name, want_hex in doc["files"].items():
            fpath = root / name
            if not fpath.exists():
                raise ValueError(f"missing live file: {name}")
            got_hex = hashlib.sha256(read_regular_bytes(fpath)).hexdigest()
            if not hmac.compare_digest(got_hex, want_hex):
                raise ValueError(f"file hash mismatch for {name}: got {got_hex}, want {want_hex}")

    return {
        "ok": True,
        "version": ver,
        "manifest_sha256": got_sha,
        "ed25519_key_id": key_id,
        "slhdsa_verified": bool(slh_fp),
        "slhdsa_fingerprint": slh_fp,
        "manifest": doc,
    }


# ---------------------------------------------------------------- CLI subcommands

def cmd_keygen(ns: argparse.Namespace) -> int:
    out_path = Path(ns.out)
    pub_path = out_path.with_name(out_path.name + ".pub")
    if not ns.allow_in_repo and inside_git_worktree(out_path):
        sys.exit("refusing to write offline Ed25519 signing key inside a git worktree (use --allow-in-repo for tests)")
    if not ns.force and (os.path.lexists(out_path) or os.path.lexists(pub_path)):
        sys.exit(f"refusing to overwrite existing key file: {out_path}")
    if os.path.islink(out_path) or os.path.islink(pub_path):
        sys.exit("refusing to write through symlink")
    seed = secrets.token_bytes(32)
    pk = ed25519_public_key(seed)
    kid = ed25519_key_id(pk)
    pk_b64 = base64.b64encode(pk).decode("ascii")
    sk_doc = {
        "alg": "ed25519",
        "domain": ED25519_DOMAIN,
        "key_id": kid,
        "pubkey": pk_b64,
        "schema": SIG_SCHEMA,
        "seed": base64.b64encode(seed).decode("ascii"),
    }
    pk_doc = {
        "alg": "ed25519",
        "domain": ED25519_DOMAIN,
        "key_id": kid,
        "pubkey": pk_b64,
        "schema": SIG_SCHEMA,
    }
    write_atomic(out_path, (json.dumps(sk_doc, sort_keys=True, indent=2) + "\n").encode("ascii"), mode=0o600)
    write_atomic(pub_path, (json.dumps(pk_doc, sort_keys=True, indent=2) + "\n").encode("ascii"), mode=0o644)
    print(f"wrote {out_path} (0600) and {pub_path} (0644)")
    print(f"key_id {kid}")
    print(f"pubkey {pk_b64}")
    return 0


def cmd_manifest(ns: argparse.Namespace) -> int:
    root = Path(ns.root).resolve() if ns.root else ROOT
    if ns.sync:
        sync_assets(root)
    doc, raw = build_manifest(root, built=ns.built, commit=ns.commit, url=ns.url)
    if ns.out == "-":
        sys.stdout.buffer.write(raw)
        return 0
    out_path = Path(ns.out) if ns.out else (root / "release.json")
    write_atomic(out_path, raw, mode=0o644)
    print(f"wrote {out_path}")
    print(f"version {doc['version']}")
    print(f"manifest_sha256 {hashlib.sha256(raw).hexdigest()}")
    return 0


def cmd_sign(ns: argparse.Namespace) -> int:
    manifest_path = Path(ns.manifest)
    manifest_bytes = read_regular_bytes(manifest_path, 256 * 1024)
    doc = validate_manifest_doc(json_loads_strict(manifest_bytes.decode("utf-8")))
    seed, pk = load_ed25519_private_key(Path(ns.key))
    sig_doc = sign_manifest_bytes(manifest_bytes, seed)
    sig_out = Path(ns.out) if ns.out else manifest_path.with_name(manifest_path.name + ".sig")
    sig_raw = (json.dumps(sig_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    write_atomic(sig_out, sig_raw, mode=0o644)
    print(f"wrote {sig_out}")
    print(f"key_id {sig_doc['key_id']}")
    print(f"manifest_sha256 {sig_doc['manifest_sha256']}")

    slh_pks_b64: list[str] = []
    if ns.slhdsa_key:
        slh_mod = load_slhdsa_module(ns.slhdsa_module)
        slh_sk, slh_pk = slh_mod.load_private_key(Path(ns.slhdsa_key))
        slh_sig = slh_mod.sign_detached(manifest_bytes, slh_sk, namespace=SLHDSA_NAMESPACE)
        slh_out = Path(ns.slhdsa_out) if ns.slhdsa_out else manifest_path.with_name(manifest_path.name + ".slhdsa.sig")
        write_atomic(slh_out, slh_sig, mode=0o644)
        slh_pks_b64.append(base64.b64encode(slh_pk).decode("ascii"))
        print(f"wrote {slh_out}")
        print(f"slhdsa_fingerprint {slh_mod.pk_fingerprint(slh_pk)}")

    if ns.pin:
        all_files = dict(doc["files"])
        if isinstance(doc.get("test_files"), dict):
            all_files.update(doc["test_files"])
        pin_doc: dict[str, Any] = {
            "version": doc["version"],
            "url": doc["url"],
            "versioned_path": doc["versioned_path"],
            "manifest_sha256": sig_doc["manifest_sha256"],
            "release_pubkeys": [base64.b64encode(pk).decode("ascii")],
            "require_signed": True,
            "files": all_files,
        }
        if slh_pks_b64:
            pin_doc["slhdsa_pubkeys"] = slh_pks_b64
        pin_path = Path(ns.pin)
        write_atomic(pin_path, (json.dumps(pin_doc, indent=2) + "\n").encode("utf-8"), mode=0o644)
        print(f"wrote {pin_path}")
    return 0


def cmd_verify(ns: argparse.Namespace) -> int:
    manifest_path = Path(ns.manifest)
    sig_path = Path(ns.sig) if ns.sig else manifest_path.with_name(manifest_path.name + ".sig")
    manifest_bytes = read_regular_bytes(manifest_path, 256 * 1024)
    sig_bytes = read_regular_bytes(sig_path, 65536)
    ed_pks = [parse_ed25519_pubkey_arg(p) for p in ns.pubkey]

    slh_pks: list[bytes] = []
    slh_mod = None
    slh_sig_bytes: bytes | None = None
    if ns.slhdsa_pubkey:
        slh_mod = load_slhdsa_module(ns.slhdsa_module)
        for arg in ns.slhdsa_pubkey:
            slh_pks.extend(parse_slhdsa_pubkey_arg(arg, slh_mod))
        slh_sig_path = Path(ns.slhdsa_sig) if ns.slhdsa_sig else manifest_path.with_name(manifest_path.name + ".slhdsa.sig")
        if slh_sig_path.exists():
            slh_sig_bytes = read_regular_bytes(slh_sig_path, 65536)
        else:
            slh_sig_bytes = None

    root = Path(ns.root).resolve() if ns.root else None
    try:
        res = verify_manifest_bytes(
            manifest_bytes,
            sig_bytes,
            ed_pks,
            expected_version=ns.expected_version,
            min_version=ns.min_version,
            expected_manifest_sha256=ns.expected_manifest_sha256,
            slhdsa_sig_bytes=slh_sig_bytes,
            trusted_slhdsa_pks=slh_pks or None,
            slh_mod=slh_mod,
            root=root,
        )
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 2

    if ns.json:
        out = {k: v for k, v in res.items() if k != "manifest"}
        print(json.dumps(out, sort_keys=True))
    else:
        print(f"OK  version={res['version']} manifest_sha256={res['manifest_sha256']} key_id={res['ed25519_key_id']}"
              + (f" slhdsa={res['slhdsa_fingerprint']}" if res["slhdsa_verified"] else ""))
    return 0


def cmd_stage(ns: argparse.Namespace) -> int:
    root = Path(ns.root).resolve() if ns.root else ROOT
    raw_out = Path(ns.out)
    if os.path.islink(raw_out):
        sys.exit(f"refusing to stage into symlink: {raw_out}")
    out_dir = raw_out.resolve()
    manifest_path = Path(ns.manifest)
    sig_path = Path(ns.sig) if ns.sig else manifest_path.with_name(manifest_path.name + ".sig")
    manifest_bytes = read_regular_bytes(manifest_path, 256 * 1024)
    sig_bytes = read_regular_bytes(sig_path, 65536)
    ed_pks = [parse_ed25519_pubkey_arg(p) for p in ns.pubkey]

    slh_pks: list[bytes] = []
    slh_mod = None
    slh_sig_bytes: bytes | None = None
    slh_sig_path = Path(ns.slhdsa_sig) if ns.slhdsa_sig else manifest_path.with_name(manifest_path.name + ".slhdsa.sig")
    if ns.slhdsa_pubkey:
        slh_mod = load_slhdsa_module(ns.slhdsa_module)
        for arg in ns.slhdsa_pubkey:
            slh_pks.extend(parse_slhdsa_pubkey_arg(arg, slh_mod))
        if slh_sig_path.exists():
            slh_sig_bytes = read_regular_bytes(slh_sig_path, 65536)
    elif slh_sig_path.exists():
        slh_sig_bytes = read_regular_bytes(slh_sig_path, 65536)

    res = verify_manifest_bytes(
        manifest_bytes,
        sig_bytes,
        ed_pks,
        slhdsa_sig_bytes=slh_sig_bytes,
        trusted_slhdsa_pks=slh_pks or None,
        slh_mod=slh_mod,
        root=root,
    )
    doc = res["manifest"]
    ver = doc["version"]
    parse_semver(ver)

    out_dir.mkdir(parents=True, exist_ok=True)
    vdir = out_dir / "v" / ver
    if os.path.islink(out_dir / "v") or os.path.islink(vdir):
        sys.exit("refusing to stage through symlink under /v/")
    vdir.mkdir(parents=True, exist_ok=True)

    def copy_checked(src_rel: str, want_hex: str, dest: Path) -> None:
        if not is_safe_relpath(src_rel):
            raise ValueError(f"unsafe relative path: {src_rel!r}")
        data = read_regular_bytes(root / src_rel)
        if hashlib.sha256(data).hexdigest() != want_hex:
            raise ValueError(f"source file changed during stage: {src_rel}")
        resolved_dest = dest.resolve()
        if not str(resolved_dest).startswith(str(out_dir) + os.sep):
            raise ValueError(f"destination escapes staging root: {dest}")
        write_atomic(dest, data, mode=0o644)

    for name, want_hex in doc["files"].items():
        copy_checked(name, want_hex, out_dir / name)
        copy_checked(name, want_hex, vdir / name)

    for dest_dir in (out_dir, vdir):
        write_atomic(dest_dir / "release.json", manifest_bytes, mode=0o644)
        write_atomic(dest_dir / "release.json.sig", sig_bytes, mode=0o644)
        if slh_sig_bytes is not None:
            write_atomic(dest_dir / "release.json.slhdsa.sig", slh_sig_bytes, mode=0o644)

    if ns.include_headers and (root / "_headers").is_file():
        write_atomic(out_dir / "_headers", read_regular_bytes(root / "_headers"), mode=0o644)

    if ns.include_tests and isinstance(doc.get("test_files"), dict):
        for name, want_hex in doc["test_files"].items():
            copy_checked(name, want_hex, out_dir / name)

    # Post-validate every staged file in both root and /v/<version>/
    for check_dir in (out_dir, vdir):
        if hashlib.sha256(read_regular_bytes(check_dir / "release.json", 256 * 1024)).hexdigest() != res["manifest_sha256"]:
            sys.exit(f"post-validation failed: {check_dir / 'release.json'} digest mismatch")
        for name, want_hex in doc["files"].items():
            got = hashlib.sha256(read_regular_bytes(check_dir / name)).hexdigest()
            if got != want_hex:
                sys.exit(f"post-validation failed: {check_dir / name} digest mismatch")

    print(f"staged version {ver} into {out_dir} and {vdir}")
    print(f"manifest_sha256 {res['manifest_sha256']}")
    return 0


def cmd_default_sync(args: list[str]) -> int:
    pin_path: Path | None = None
    if args[:1] == ["--pin"] and len(args) == 2:
        pin_path = Path(args[1])
    elif args:
        sys.exit(__doc__.strip().splitlines()[0])
    ver, hashes = sync_assets(ROOT)
    for f, h in hashes.items():
        print(h, f)
    print("version", ver)
    if pin_path:
        pin_path.write_text(json.dumps({"version": ver, "url": URL, "files": hashes}, indent=2) + "\n", encoding="utf-8")
        print("wrote", pin_path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hashes.py", description="Bashboard loader release & signing helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="Generate offline Ed25519 release signing keypair")
    kg.add_argument("--out", required=True, help="Output private key path (writes <out>.pub alongside)")
    kg.add_argument("--force", action="store_true", help="Overwrite existing key files")
    kg.add_argument("--allow-in-repo", action="store_true", help="Allow writing inside a git worktree (tests only)")
    kg.set_defaults(func=cmd_keygen)

    mf = sub.add_parser("manifest", help="Emit canonical release.json manifest")
    mf.add_argument("--out", help="Output path (default: <root>/release.json; '-' for stdout)")
    mf.add_argument("--root", help="Loader directory (default: repo root)")
    mf.add_argument("--built", help="UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    mf.add_argument("--commit", help="40-hex git commit (default: git rev-parse HEAD)")
    mf.add_argument("--url", default=URL, help=f"Canonical loader origin (default: {URL})")
    mf.add_argument("--sync", action="store_true", help="Sync SRI, sw.js FILE_HASHES, and README.md before emitting")
    mf.set_defaults(func=cmd_manifest)

    sg = sub.add_parser("sign", help="Sign release.json with offline Ed25519 (+ optional SLH-DSA-SHA2-256s)")
    sg.add_argument("--manifest", required=True, help="Path to canonical release.json")
    sg.add_argument("--key", required=True, help="Path to mode-0600 Ed25519 private key JSON")
    sg.add_argument("--out", help="Output signature path (default: <manifest>.sig)")
    sg.add_argument("--slhdsa-key", help="Optional path to mode-0600 SLH-DSA-SHA2-256s private key")
    sg.add_argument("--slhdsa-out", help="Optional SLH-DSA signature path (default: <manifest>.slhdsa.sig)")
    sg.add_argument("--slhdsa-module", help="Optional path to bashboard/srv/slh_dsa.py")
    sg.add_argument("--pin", help="Optional path to write signed bashboard link/loader.json pin")
    sg.set_defaults(func=cmd_sign)

    vf = sub.add_parser("verify", help="Verify signed release.json (+ optional SLH-DSA + files)")
    vf.add_argument("--manifest", required=True, help="Path to release.json")
    vf.add_argument("--sig", help="Path to release.json.sig (default: <manifest>.sig)")
    vf.add_argument("--pubkey", action="append", required=True, help="Trusted Ed25519 pubkey (base64 or .pub file)")
    vf.add_argument("--slhdsa-sig", help="Path to release.json.slhdsa.sig")
    vf.add_argument("--slhdsa-pubkey", action="append", default=[], help="Trusted SLH-DSA-SHA2-256s pubkey (forces dual verify)")
    vf.add_argument("--slhdsa-module", help="Optional path to bashboard/srv/slh_dsa.py")
    vf.add_argument("--root", help="Optional loader root directory to verify live file hashes")
    vf.add_argument("--expected-version", help="Require exact semver match")
    vf.add_argument("--min-version", help="Reject versions older than this semver")
    vf.add_argument("--expected-manifest-sha256", help="Require exact manifest SHA-256")
    vf.add_argument("--json", action="store_true", help="Emit JSON result")
    vf.set_defaults(func=cmd_verify)

    st = sub.add_parser("stage", help="Stage immutable /v/<version>/ and root release artifacts")
    st.add_argument("--out", required=True, help="Output staging directory")
    st.add_argument("--manifest", required=True, help="Path to release.json")
    st.add_argument("--sig", help="Path to release.json.sig (default: <manifest>.sig)")
    st.add_argument("--pubkey", action="append", required=True, help="Trusted Ed25519 pubkey(s) to verify before staging")
    st.add_argument("--slhdsa-sig", help="Path to release.json.slhdsa.sig")
    st.add_argument("--slhdsa-pubkey", action="append", default=[], help="Trusted SLH-DSA pubkey(s) to verify before staging")
    st.add_argument("--slhdsa-module", help="Optional path to bashboard/srv/slh_dsa.py")
    st.add_argument("--root", help="Loader directory (default: repo root)")
    st.add_argument("--include-headers", action="store_true", help="Copy _headers template into staging root")
    st.add_argument("--include-tests", action="store_true", help="Also copy test/* into staging root")
    st.set_defaults(func=cmd_stage)

    return p


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] == "--pin":
        return cmd_default_sync(args)
    ns = build_parser().parse_args(args)
    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
