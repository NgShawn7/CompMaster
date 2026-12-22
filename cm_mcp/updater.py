"""Update checker & opt-in safe self-updater (stdlib only, no external dependencies)."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from urllib.parse import urlsplit
import urllib.request
import zipfile

from cm_mcp import __version__, ed25519
from cm_mcp.logging_utils import get_logger, log_exception
from cm_mcp.paths import ensure_sys_paths

ensure_sys_paths()

logger = get_logger(__name__)

GITHUB_REPO = "NgShawn7/CompMaster"
GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/NgShawn7/CompMaster/releases/latest"
GITHUB_RELEASES_URL = "https://github.com/NgShawn7/CompMaster/releases"
ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    }
)
UPDATE_STATE_FILE = "update_state.json"
MAX_API_BYTES = 1 * 1024 * 1024
MAX_SUMS_BYTES = 2 * 1024 * 1024
MAX_SIGNATURE_BYTES = 4096
MAX_ZIP_BYTES = 100 * 1024 * 1024
MAX_RELEASE_NOTES_CHARS = 1200

# Ed25519 public key (64 hex characters) used to verify SHA256SUMS.txt.sig.
# Intentionally empty until the release signing keypair is provisioned; an empty
# or malformed key always fails closed (SIGNATURE_INVALID), never bypassed.
UPDATER_SIGNING_PUBKEY_HEX = ""

_FORBIDDEN_ZIP_SEGMENTS = frozenset(
    {
        ".cm_state",
        ".cu_state",
        ".git",
        "session.key",
        "policy_profile.json",
        "app_consent.json",
        "ui_settings.json",
        "update_state.json",
        "control_center.json",
        "mcp_http.token",
        "guard.pid",
        "watchdog.pid",
        ".env",
    }
)


def detect_install_kind(root_dir: Path) -> str:
    root = Path(root_dir)
    if (root / ".git").exists():
        return "git"
    if (root / "plugin.json").exists() and (root / "hooks.json").exists():
        return "plugin_zip"
    return "mcp_zip"


def parse_semver(tag: str) -> Tuple[int, int, int, Tuple[Tuple[int, Any], ...]]:
    """Parse `v3.0.0`, `3.10.0`, or `3.0.0-rc.1` into a comparable tuple."""
    if not isinstance(tag, str):
        raise ValueError("Semver tag must be a string.")
    s = tag.strip()
    if not s:
        raise ValueError("Empty semver tag.")
    if s[0] in ("v", "V"):
        s = s[1:]
    s = s.split("+", 1)[0]
    if not s:
        raise ValueError(f"Invalid semver tag: {tag!r}")
    if "-" in s:
        core, prerelease = s.split("-", 1)
    else:
        core, prerelease = s, ""
    parts = core.split(".")
    if len(parts) < 1 or len(parts) > 3:
        raise ValueError(f"Invalid semver core: {tag!r}")
    nums: List[int] = []
    for part in parts:
        if not part.isdigit():
            raise ValueError(f"Invalid semver component: {tag!r}")
        nums.append(int(part))
    while len(nums) < 3:
        nums.append(0)
    if prerelease:
        idents: List[Tuple[int, Any]] = []
        for piece in prerelease.split("."):
            if piece == "":
                raise ValueError(f"Invalid prerelease identifier: {tag!r}")
            if piece.isdigit():
                idents.append((0, int(piece)))
            else:
                idents.append((1, piece))
        pre_tuple: Tuple[Tuple[int, Any], ...] = tuple(idents)
    else:
        # Release sentinel greater than any numeric/alphanumeric prerelease identifier.
        pre_tuple = ((2, ""),)
    return (nums[0], nums[1], nums[2], pre_tuple)


def is_newer_version(latest: str, current: str) -> bool:
    try:
        return parse_semver(str(latest)) > parse_semver(str(current))
    except Exception:
        return False


def validate_download_url(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("Download URL must be a string.")
    u = url.strip()
    parsed = urlsplit(u)
    if parsed.scheme != "https":
        raise ValueError(f"HTTPS required for download URL: {u!r}")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError(f"Download host not allowed: {host!r}")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in download URL are not allowed.")
    return u


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates every redirect hop against the allowlisted HTTPS hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_download_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        if int(ctx.cert_store_stats().get("x509_ca", 0) or 0) > 0:
            return ctx
    except (ssl.SSLError, OSError, ValueError, AttributeError) as exc:
        log_exception(logger, "TLS certificate-store probe failed; falling back to CA bundle candidates", exc)
    candidates: List[str] = []
    env_file = os.environ.get("SSL_CERT_FILE")
    if env_file:
        candidates.append(env_file)
    candidates.extend(
        [
            r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt",
            r"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt",
            r"C:\msys64\etc\ssl\certs\ca-bundle.crt",
            r"C:\msys64\ucrt64\etc\ssl\certs\ca-bundle.crt",
            r"C:\msys64\ucrt64\etc\pki\ca-trust\extracted\pem\tls-ca-bundle.pem",
        ]
    )
    for candidate in candidates:
        try:
            if candidate and Path(candidate).is_file():
                ctx.load_verify_locations(cafile=candidate)
                if int(ctx.cert_store_stats().get("x509_ca", 0) or 0) > 0:
                    break
        except (OSError, ssl.SSLError, ValueError) as exc:
            log_exception(logger, f"Failed to load TLS CA bundle candidate {candidate!r}", exc)
            continue
    return ctx


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_build_ssl_context()),
        _SafeRedirectHandler(),
    )


def has_system_profile() -> bool:
    """Return True if a ProgramData admin system profile locks local policy."""
    try:
        import policy_profile  # type: ignore
    except ImportError as exc:
        log_exception(logger, "policy_profile unavailable while checking system profile lock", exc)
        policy_profile = None
    if policy_profile is not None:
        direct = getattr(policy_profile, "has_system_profile", None)
        if callable(direct):
            try:
                return bool(direct())
            except Exception as exc:  # noqa: BLE001 - fail closed if the system-lock check errors
                log_exception(
                    logger,
                    "System profile lock check failed; failing closed",
                    exc,
                    level=logging.WARNING,
                )
                return True
        for attr in (
            "get_system_profile_path",
            "get_primary_system_profile_path",
            "get_legacy_system_profile_path",
        ):
            fn = getattr(policy_profile, attr, None)
            if callable(fn):
                try:
                    p = fn()
                    if p is not None and Path(p).exists():
                        return True
                except (OSError, ValueError, TypeError, AttributeError) as exc:
                    log_exception(logger, f"System profile path check {attr} failed", exc)
        return False
    prog = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return any(
        (Path(prog) / folder / "policy_profile.json").exists()
        for folder in ("CompMaster", "LocalComputerUse")
    )


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{int(time.time() * 1000)}.tmp")
    try:
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            if tmp.exists():
                tmp.unlink()


def _safe_read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


class _ResponseTooLarge(Exception):
    pass


def _http_get_bytes(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    max_bytes: int,
    timeout_sec: float,
) -> bytes:
    safe_url = validate_download_url(url)
    opener = _build_opener()
    req = urllib.request.Request(  # noqa: S310 - URL validated by validate_download_url allowlist
        safe_url,
        headers=headers or {"User-Agent": f"CompMaster/{__version__}"},
        method="GET",
    )
    with opener.open(req, timeout=timeout_sec) as resp:  # noqa: S310 - URL validated by validate_download_url allowlist
        status = int(getattr(resp, "status", 200) or 200)
        if status < 200 or status >= 300:
            raise ValueError(f"HTTP {status}")
        try:
            clen = int(resp.headers.get("Content-Length") or "0")
        except (TypeError, ValueError):
            clen = 0
        if clen > max_bytes:
            raise _ResponseTooLarge(f"Response exceeds {max_bytes} bytes.")
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = resp.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _ResponseTooLarge(f"Response exceeds {max_bytes} bytes.")
            chunks.append(chunk)
        return b"".join(chunks)


def _invoke_fetcher(
    fetcher: Callable[..., Any],
    url: str,
    headers: Dict[str, str],
    timeout_sec: float,
) -> Any:
    attempts = (
        lambda: fetcher(url, headers=headers, timeout=timeout_sec),
        lambda: fetcher(url, headers, timeout_sec),
        lambda: fetcher(url, timeout=timeout_sec),
        lambda: fetcher(url),
    )
    last_exc: Optional[BaseException] = None
    for attempt in attempts:
        try:
            return attempt()
        except TypeError as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Fetcher invocation failed.")


def _parse_release_json(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if hasattr(raw, "read") and not isinstance(raw, (bytes, bytearray, str)):
        raw = raw.read()
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_API_BYTES:
            raise _ResponseTooLarge(f"API response exceeds {MAX_API_BYTES} bytes.")
        raw = bytes(raw).decode("utf-8-sig")
    if isinstance(raw, str):
        if len(raw.encode("utf-8")) > MAX_API_BYTES:
            raise _ResponseTooLarge(f"API response exceeds {MAX_API_BYTES} bytes.")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("GitHub release response was not a JSON object.")
        return parsed
    raise ValueError("Unsupported fetcher response type.")


def _trim_release_notes(notes: Any) -> str:
    text = str(notes or "")
    if len(text) <= MAX_RELEASE_NOTES_CHARS:
        return text
    return text[: MAX_RELEASE_NOTES_CHARS - 3] + "..."


def _select_release_assets(
    assets: Any, install_kind: str, tag: str
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    zip_name: Optional[str] = None
    zip_url: Optional[str] = None
    sums_url: Optional[str] = None
    sums_sig_url: Optional[str] = None
    if not isinstance(assets, list):
        return zip_name, zip_url, sums_url, sums_sig_url
    tag_l = str(tag or "").strip().lower()
    tag_v = tag_l if tag_l.startswith("v") else (f"v{tag_l}" if tag_l else "")
    zip_candidates: List[Tuple[str, str]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        aname = str(asset.get("name") or "")
        alow = aname.lower()
        aurl = str(asset.get("browser_download_url") or asset.get("url") or "")
        if alow.endswith("sha256sums.txt.sig") and sums_sig_url is None and aurl:
            sums_sig_url = aurl
        if alow.endswith("sha256sums.txt") and sums_url is None and aurl:
            sums_url = aurl
        if alow.endswith(".zip") and aurl:
            if install_kind == "mcp_zip":
                if alow.startswith("compmaster-mcp-v"):
                    zip_candidates.append((alow, aurl))
            else:
                if alow.startswith("compmaster-v"):
                    zip_candidates.append((alow, aurl))
    if zip_candidates:
        chosen = zip_candidates[0]
        if tag_v:
            expected_mcp = f"compmaster-mcp-{tag_v}.zip"
            expected_plugin = f"compmaster-{tag_v}.zip"
            expected = expected_mcp if install_kind == "mcp_zip" else expected_plugin
            for name_l, url in zip_candidates:
                if name_l == expected:
                    chosen = (name_l, url)
                    break
        # Preserve original asset filename casing from the API list when possible.
        for asset in assets:
            if isinstance(asset, dict):
                aname = str(asset.get("name") or "")
                if aname.lower() == chosen[0]:
                    zip_name = aname
                    zip_url = chosen[1]
                    break
        if zip_name is None:
            zip_name = chosen[0]
            zip_url = chosen[1]
    return zip_name, zip_url, sums_url, sums_sig_url


def _cache_is_fresh(cached: Dict[str, Any], now: float, max_age_seconds: int) -> bool:
    raw = cached.get("checkedAt")
    if raw is None:
        return False
    try:
        age = now - float(raw)
    except (TypeError, ValueError):
        return False
    return 0 <= age < float(max_age_seconds)


def _normalize_cached_update(
    cached: Dict[str, Any], root_dir: Path, current_version: str, *, cached_flag: bool
) -> Dict[str, Any]:
    out = dict(cached)
    out.setdefault("sha256SumsSigUrl", None)
    out["currentVersion"] = str(current_version)
    try:
        out["installKind"] = detect_install_kind(root_dir)
    except OSError as exc:
        log_exception(logger, "Failed to detect install kind while normalizing cached update", exc)
    tag = str(out.get("latestTag") or out.get("latestVersion") or "").strip()
    out["updateAvailable"] = bool(is_newer_version(tag, current_version)) if tag else False
    out["cached"] = bool(cached_flag)
    if out.get("ok") is False:
        out["status"] = str(out.get("status") or "CHECK_FAILED")
    elif out.get("updateAvailable"):
        out["status"] = "UPDATE_AVAILABLE"
    elif tag:
        out["status"] = "UP_TO_DATE"
    elif out.get("status") not in {"CHECK_FAILED", "NEVER_CHECKED"}:
        out["status"] = str(out.get("status") or "UP_TO_DATE")
    return out


def check_for_updates(
    state_dir: Path,
    root_dir: Path,
    current_version: str,
    *,
    force: bool = False,
    max_age_seconds: int = 86400,
    timeout_sec: float = 8.0,
    fetcher: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    sd = Path(state_dir)
    root = Path(root_dir)
    cache_path = sd / UPDATE_STATE_FILE
    now = time.time()
    try:
        install_kind = detect_install_kind(root)
    except Exception:
        install_kind = "mcp_zip"

    if not force:
        cached = _safe_read_json(cache_path)
        if cached is not None and _cache_is_fresh(cached, now, max_age_seconds):
            return _normalize_cached_update(cached, root, current_version, cached_flag=True)

    headers = {
        "User-Agent": f"CompMaster/{current_version}",
        "Accept": "application/vnd.github+json",
    }
    try:
        if fetcher is not None:
            raw = _invoke_fetcher(fetcher, GITHUB_LATEST_RELEASE_URL, headers, timeout_sec)
            data = _parse_release_json(raw)
        else:
            raw_bytes = _http_get_bytes(
                GITHUB_LATEST_RELEASE_URL,
                headers=headers,
                max_bytes=MAX_API_BYTES,
                timeout_sec=timeout_sec,
            )
            data = _parse_release_json(raw_bytes)
    except Exception as exc:
        failed = {
            "ok": False,
            "status": "CHECK_FAILED",
            "error": str(exc)[:240],
            "currentVersion": str(current_version),
            "latestVersion": None,
            "latestTag": None,
            "updateAvailable": False,
            "releaseUrl": GITHUB_RELEASES_URL,
            "publishedAt": None,
            "releaseNotes": "",
            "installKind": install_kind,
            "zipAssetName": None,
            "zipAssetUrl": None,
            "sha256SumsUrl": None,
            "sha256SumsSigUrl": None,
            "checkedAt": now,
            "cached": False,
        }
        try:
            _atomic_write_json(cache_path, failed)
        except (OSError, TypeError, ValueError) as exc:
            log_exception(logger, "Failed to persist failed update-check cache", exc, level=logging.WARNING)
        return failed

    tag = str(data.get("tag_name") or data.get("name") or "").strip()
    latest_version = tag.lstrip("vV") if tag else ""
    release_url = str(data.get("html_url") or GITHUB_RELEASES_URL)
    published_at = str(data.get("published_at") or data.get("created_at") or "")
    notes = _trim_release_notes(data.get("body"))
    zip_name, zip_url, sums_url, sums_sig_url = _select_release_assets(
        data.get("assets"), install_kind, tag
    )
    update_available = bool(is_newer_version(tag, current_version)) if tag else False

    result: Dict[str, Any] = {
        "ok": True,
        "status": "UPDATE_AVAILABLE" if update_available else "UP_TO_DATE",
        "currentVersion": str(current_version),
        "latestVersion": latest_version,
        "latestTag": tag,
        "updateAvailable": update_available,
        "releaseUrl": release_url,
        "publishedAt": published_at,
        "releaseNotes": notes,
        "installKind": install_kind,
        "zipAssetName": zip_name,
        "zipAssetUrl": zip_url,
        "sha256SumsUrl": sums_url,
        "sha256SumsSigUrl": sums_sig_url,
        "checkedAt": now,
        "cached": False,
    }
    try:
        _atomic_write_json(cache_path, result)
    except (OSError, TypeError, ValueError) as exc:
        log_exception(logger, "Failed to persist update-check cache", exc, level=logging.WARNING)
    return result


def get_update_status(state_dir: Path, root_dir: Path, current_version: str) -> Dict[str, Any]:
    """Read-only cached update status. Performs zero network calls."""
    sd = Path(state_dir)
    try:
        install_kind = detect_install_kind(Path(root_dir))
    except Exception:
        install_kind = "mcp_zip"
    cached = _safe_read_json(sd / UPDATE_STATE_FILE)
    if cached is None:
        return {
            "ok": True,
            "status": "NEVER_CHECKED",
            "currentVersion": str(current_version),
            "latestVersion": None,
            "latestTag": None,
            "updateAvailable": False,
            "releaseUrl": GITHUB_RELEASES_URL,
            "publishedAt": None,
            "releaseNotes": "",
            "installKind": install_kind,
            "zipAssetName": None,
            "zipAssetUrl": None,
            "sha256SumsUrl": None,
            "sha256SumsSigUrl": None,
            "checkedAt": None,
            "cached": False,
            "lastCheckOk": None,
        }
    out = _normalize_cached_update(cached, Path(root_dir), current_version, cached_flag=True)
    out["ok"] = True
    out["lastCheckOk"] = bool(cached.get("ok", True))
    return out


def parse_sha256sums(text: str) -> Dict[str, str]:
    sums: Dict[str, str] = {}
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest = parts[0].strip().lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            continue
        name = parts[1].strip().lstrip("*").strip()
        if name.startswith("./"):
            name = name[2:]
        name = name.replace("\\", "/")
        if name:
            sums[name] = digest
    return sums


def verify_file_sha256(file_path: Path, expected_hex: str) -> bool:
    expected = str(expected_hex or "").strip().lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        return False
    hasher = hashlib.sha256()
    try:
        with Path(file_path).open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
    except Exception:
        return False
    return hmac.compare_digest(hasher.hexdigest(), expected)


def validate_zip_members(zip_path: Path) -> List[str]:
    """Fail-closed zip member validation. Returns safe normalized file member names."""
    members: List[str] = []
    try:
        with zipfile.ZipFile(Path(zip_path), "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise ValueError("EMPTY_ARCHIVE")
            for info in infos:
                raw = str(info.filename or "")
                if not raw:
                    raise ValueError("EMPTY_MEMBER_NAME")
                if raw.startswith("/") or raw.startswith("\\"):
                    raise ValueError(f"ZIP_SLIP_ABSOLUTE: {raw}")
                if re.match(r"^[A-Za-z]:", raw):
                    raise ValueError(f"ZIP_SLIP_DRIVE: {raw}")
                if "\x00" in raw:
                    raise ValueError(f"ZIP_INVALID_NUL: {raw!r}")
                raw_parts = re.split(r"[\\/]+", raw)
                if any(part == ".." for part in raw_parts):
                    raise ValueError(f"ZIP_SLIP_TRAVERSAL: {raw}")
                mode = (int(info.external_attr or 0) >> 16) & 0xFFFF
                low_mode = int(info.external_attr or 0) & 0o170000
                if stat.S_ISLNK(mode) or low_mode == 0o120000:
                    raise ValueError(f"ZIP_SYMLINK_FORBIDDEN: {raw}")
                segments = [part for part in raw_parts if part not in ("", ".")]
                if any(part.lower() in _FORBIDDEN_ZIP_SEGMENTS for part in segments):
                    raise ValueError(f"ZIP_FORBIDDEN_PATH: {raw}")
                if info.is_dir():
                    continue
                if not segments:
                    continue
                members.append("/".join(segments))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"INVALID_ZIP: {exc}") from exc
    if not members:
        raise ValueError("EMPTY_ARCHIVE")
    return members


def _invoke_downloader(downloader: Callable[..., Any], url: str) -> Any:
    attempts = (
        lambda: downloader(url),
        lambda: downloader(url, timeout=30.0),
    )
    last_exc: Optional[BaseException] = None
    for attempt in attempts:
        try:
            return attempt()
        except TypeError as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Downloader invocation failed.")


def _download_to_file(
    url: str,
    dest: Path,
    *,
    max_bytes: int,
    timeout_sec: float,
    headers: Optional[Dict[str, str]] = None,
    downloader: Optional[Callable[..., Any]] = None,
) -> int:
    safe_url = validate_download_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if downloader is not None:
        raw = _invoke_downloader(downloader, safe_url)
        if hasattr(raw, "read") and not isinstance(raw, (bytes, bytearray, str)):
            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = raw.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise _ResponseTooLarge(f"Download exceeds {max_bytes} bytes.")
                chunks.append(chunk)
            data = b"".join(chunks)
        elif isinstance(raw, (bytes, bytearray)):
            data = bytes(raw)
            if len(data) > max_bytes:
                raise _ResponseTooLarge(f"Download exceeds {max_bytes} bytes.")
        elif isinstance(raw, str):
            data = raw.encode("utf-8")
            if len(data) > max_bytes:
                raise _ResponseTooLarge(f"Download exceeds {max_bytes} bytes.")
        else:
            raise ValueError("Unsupported downloader response type.")
        dest.write_bytes(data)
        return len(data)

    opener = _build_opener()
    req = urllib.request.Request(  # noqa: S310 - URL validated by validate_download_url allowlist
        safe_url,
        headers=headers or {"User-Agent": f"CompMaster/{__version__}"},
        method="GET",
    )
    total = 0
    with opener.open(req, timeout=timeout_sec) as resp:  # noqa: S310 - URL validated by validate_download_url allowlist
        status = int(getattr(resp, "status", 200) or 200)
        if status < 200 or status >= 300:
            raise ValueError(f"HTTP {status}")
        try:
            clen = int(resp.headers.get("Content-Length") or "0")
        except (TypeError, ValueError):
            clen = 0
        if clen > max_bytes:
            raise _ResponseTooLarge(f"Download exceeds {max_bytes} bytes.")
        with dest.open("wb") as out:
            while True:
                chunk = resp.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise _ResponseTooLarge(f"Download exceeds {max_bytes} bytes.")
                out.write(chunk)
    return total


def _lookup_expected_hash(sums: Dict[str, str], names: List[str]) -> Optional[str]:
    if not sums:
        return None
    for name in names:
        if not name:
            continue
        n = name.replace("\\", "/")
        if n in sums:
            return sums[n]
        base = n.rsplit("/", 1)[-1]
        if base in sums:
            return sums[base]
        for key, digest in sums.items():
            if key.replace("\\", "/").rsplit("/", 1)[-1].lower() == base.lower():
                return digest
    return None


def _normalize_version(version: Any) -> str:
    ver = str(version or "").strip()
    if ver[:1] in ("v", "V"):
        ver = ver[1:]
    return ver


def _resolve_updater_public_key(public_key_hex: Optional[str] = None) -> Optional[bytes]:
    raw = UPDATER_SIGNING_PUBKEY_HEX if public_key_hex is None else public_key_hex
    text = str(raw or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) != 64 or any(ch not in "0123456789abcdef" for ch in text):
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def verify_release_checksum_signature(
    data: bytes,
    signature_text: Union[bytes, bytearray, str],
    *,
    public_key_hex: Optional[str] = None,
) -> bool:
    """Verify detached Ed25519 signature over exact SHA256SUMS.txt bytes.

    `public_key_hex` override exists for tests only; production callers use the
    embedded UPDATER_SIGNING_PUBKEY_HEX constant. An empty/malformed key fails closed.
    """
    public_key = _resolve_updater_public_key(public_key_hex)
    if public_key is None:
        return False
    signature = ed25519.decode_signature(signature_text)
    if signature is None:
        return False
    return ed25519.verify(public_key, bytes(data), signature)


def download_and_verify_release(
    state_dir: Path,
    root_dir: Path,
    release_info: Optional[Dict[str, Any]] = None,
    *,
    version: Optional[str] = None,
    timeout_sec: float = 30.0,
    downloader: Optional[Callable[..., Any]] = None,
    public_key_hex: Optional[str] = None,
) -> Dict[str, Any]:
    sd = Path(state_dir)
    root = Path(root_dir)
    if isinstance(release_info, str) and version is None:
        version = release_info
        release_info = None
    info = release_info if isinstance(release_info, dict) else {}
    ver_norm = _normalize_version(
        version
        or info.get("latestVersion")
        or info.get("latestTag")
        or ""
    )
    if not ver_norm or any(ch in ver_norm for ch in ("/", "\\", "..")):
        return {"ok": False, "status": "INVALID_VERSION", "detail": "A valid release version is required."}
    zip_url = info.get("zipAssetUrl")
    sums_url = info.get("sha256SumsUrl")
    sums_sig_url = info.get("sha256SumsSigUrl")
    if not zip_url:
        return {"ok": False, "status": "ASSET_NOT_FOUND", "detail": "Release zip asset URL is missing."}
    if not sums_url:
        return {"ok": False, "status": "CHECKSUMS_NOT_FOUND", "detail": "SHA256SUMS.txt asset URL is missing."}
    if not sums_sig_url:
        return {
            "ok": False,
            "status": "SIGNATURE_MISSING",
            "detail": "SHA256SUMS.txt detached signature asset URL is missing.",
        }
    try:
        validate_download_url(str(sums_url))
        validate_download_url(str(sums_sig_url))
        validate_download_url(str(zip_url))
    except ValueError as exc:
        return {"ok": False, "status": "UNSAFE_DOWNLOAD_URL", "detail": str(exc)}

    updates_dir = sd / "updates"
    tmp_root = updates_dir / "tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    tmpdir = Path(tempfile.mkdtemp(prefix="cm_dl_", dir=str(tmp_root)))
    try:
        sums_path = tmpdir / "SHA256SUMS.txt"
        sums_sig_path = tmpdir / "SHA256SUMS.txt.sig"
        zip_name = str(info.get("zipAssetName") or "").strip()
        if not zip_name:
            try:
                zip_name = Path(urlsplit(str(zip_url)).path).name or f"compmaster-mcp-v{ver_norm}.zip"
            except Exception:
                zip_name = f"compmaster-mcp-v{ver_norm}.zip"
        zip_name = zip_name.replace("\\", "/").rsplit("/", 1)[-1]
        if not zip_name or any(ch in zip_name for ch in ("/", "\\")) or ".." in zip_name:
            return {"ok": False, "status": "INVALID_ASSET_NAME", "detail": "Rejected unsafe asset filename."}
        zip_tmp = tmpdir / zip_name

        try:
            _download_to_file(
                str(sums_url),
                sums_path,
                max_bytes=MAX_SUMS_BYTES,
                timeout_sec=timeout_sec,
                headers={
                    "User-Agent": f"CompMaster/{__version__}",
                    "Accept": "text/plain, */*",
                },
                downloader=downloader,
            )
        except _ResponseTooLarge as exc:
            return {"ok": False, "status": "SIZE_LIMIT_EXCEEDED", "detail": str(exc)}
        except Exception as exc:
            return {"ok": False, "status": "DOWNLOAD_FAILED", "detail": str(exc)[:240]}

        try:
            _download_to_file(
                str(sums_sig_url),
                sums_sig_path,
                max_bytes=MAX_SIGNATURE_BYTES,
                timeout_sec=timeout_sec,
                headers={
                    "User-Agent": f"CompMaster/{__version__}",
                    "Accept": "application/octet-stream, text/plain, */*",
                },
                downloader=downloader,
            )
        except _ResponseTooLarge as exc:
            return {"ok": False, "status": "SIGNATURE_INVALID", "detail": str(exc)[:240]}
        except Exception as exc:
            return {
                "ok": False,
                "status": "SIGNATURE_MISSING",
                "detail": f"Failed to download SHA256SUMS.txt signature: {str(exc)[:200]}",
            }

        sums_bytes = sums_path.read_bytes()
        try:
            sums_sig_bytes = sums_sig_path.read_bytes()
        except OSError as exc:
            return {
                "ok": False,
                "status": "SIGNATURE_MISSING",
                "detail": f"Unable to read SHA256SUMS.txt signature: {str(exc)[:200]}",
            }
        if not verify_release_checksum_signature(
            sums_bytes, sums_sig_bytes, public_key_hex=public_key_hex
        ):
            return {
                "ok": False,
                "status": "SIGNATURE_INVALID",
                "detail": "SHA256SUMS.txt detached signature verification failed.",
            }

        sums_text = sums_bytes.decode("utf-8-sig", errors="replace")
        sums = parse_sha256sums(sums_text)
        zip_url_path_name = ""
        try:
            zip_url_path_name = Path(urlsplit(str(zip_url)).path).name
        except Exception:
            zip_url_path_name = ""
        expected_hash = _lookup_expected_hash(sums, [zip_name, zip_url_path_name])
        if not expected_hash:
            return {
                "ok": False,
                "status": "CHECKSUM_MISSING",
                "detail": f"No SHA-256 entry found for {zip_name}.",
            }

        try:
            _download_to_file(
                str(zip_url),
                zip_tmp,
                max_bytes=MAX_ZIP_BYTES,
                timeout_sec=timeout_sec,
                headers={
                    "User-Agent": f"CompMaster/{__version__}",
                    "Accept": "application/octet-stream, application/zip, */*",
                },
                downloader=downloader,
            )
        except _ResponseTooLarge as exc:
            return {"ok": False, "status": "SIZE_LIMIT_EXCEEDED", "detail": str(exc)}
        except Exception as exc:
            return {"ok": False, "status": "DOWNLOAD_FAILED", "detail": str(exc)[:240]}

        if not verify_file_sha256(zip_tmp, expected_hash):
            return {
                "ok": False,
                "status": "CHECKSUM_MISMATCH",
                "detail": "Downloaded release archive failed SHA-256 verification.",
            }

        try:
            members = validate_zip_members(zip_tmp)
        except Exception as exc:
            return {"ok": False, "status": "ZIP_VALIDATION_FAILED", "detail": str(exc)[:240]}

        staging_dir = updates_dir / "staging" / f"v{ver_norm}"
        payload_dir = staging_dir / "payload"
        try:
            if staging_dir.exists():
                shutil.rmtree(staging_dir)
            payload_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_tmp, "r") as zf:
                infos = [i for i in zf.infolist() if not i.is_dir()]
                normalized_names = [str(i.filename or "").replace("\\", "/") for i in infos]
                first_parts = {n.split("/", 1)[0] for n in normalized_names if "/" in n}
                strip_top = (
                    len(first_parts) == 1
                    and all("/" in n for n in normalized_names)
                    and len(normalized_names) > 0
                )
                top_dir = next(iter(first_parts)) if strip_top else ""
                payload_root = payload_dir.resolve()
                for info_m, norm_name in zip(infos, normalized_names, strict=True):
                    rel = norm_name
                    if strip_top:
                        rel = rel.split("/", 1)[1] if "/" in rel else rel
                    rel = rel.lstrip("/")
                    if not rel:
                        continue
                    rel_parts = [p for p in rel.split("/") if p not in ("", ".")]
                    if not rel_parts or any(p == ".." for p in rel_parts):
                        raise ValueError(f"ZIP_SLIP_TRAVERSAL: {norm_name}")
                    dest = (payload_dir / Path(*rel_parts)).resolve()
                    try:
                        dest.relative_to(payload_root)
                    except ValueError as exc:
                        raise ValueError(f"ZIP_SLIP_ESCAPE: {norm_name}") from exc
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info_m, "r") as src, dest.open("wb") as out:
                        shutil.copyfileobj(src, out)
            if top_dir and not any(payload_dir.iterdir()):
                raise ValueError("EMPTY_ARCHIVE")
        except Exception as exc:
            try:
                if staging_dir.exists():
                    shutil.rmtree(staging_dir, ignore_errors=True)
            except OSError as cleanup_exc:
                log_exception(
                    logger,
                    "Failed to clean up failed extraction staging directory",
                    cleanup_exc,
                    level=logging.WARNING,
                )
            return {"ok": False, "status": "EXTRACT_FAILED", "detail": str(exc)[:240]}

        return {
            "ok": True,
            "status": "STAGED",
            "version": ver_norm,
            "installKind": detect_install_kind(root),
            "stagingDir": str(staging_dir),
            "payloadDir": str(payload_dir),
            "zipAssetName": zip_name,
            "zipSha256": expected_hash,
            "memberCount": len(members),
            "verified": True,
        }
    finally:
        # Always delete temporary downloads immediately on every path.
        with contextlib.suppress(OSError):
            shutil.rmtree(tmpdir, ignore_errors=True)
        with contextlib.suppress(OSError):
            if tmp_root.exists() and not any(tmp_root.iterdir()):
                tmp_root.rmdir()


_APPLY_UPDATE_SCRIPT = r'''"""Detached CompMaster self-update helper (generated; stdlib only)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

CREATE_NO_WINDOW = 0x08000000
EXCLUDED_BACKUP_NAMES = {".cm_state", ".cu_state", "dist"}


def _run_hidden(cmd, **kwargs):
    flags = CREATE_NO_WINDOW if os.name == "nt" else 0
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    kwargs.setdefault("stdout", subprocess.DEVNULL)
    kwargs.setdefault("stderr", subprocess.DEVNULL)
    if os.name == "nt":
        kwargs["creationflags"] = flags
    return subprocess.run(cmd, **kwargs)


def _atomic_write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def send_engine_shutdown(state_dir: str, root_dir: str) -> None:
    code = (
        "import os, sys; "
        "root=sys.argv[1]; sd=sys.argv[2]; "
        "sys.path.insert(0, os.path.join(root,'cli')); sys.path.insert(0, root); "
        "from pathlib import Path; from cli import cm; "
        "cm._try_ipc(Path(sd), 'shutdown', {}, timeout_s=2.5)"
    )
    try:
        _run_hidden(
            [sys.executable, "-c", code, str(root_dir), str(state_dir)],
            cwd=str(root_dir),
            timeout=8,
        )
    except Exception:
        pass


def _kill_pid(pid: int) -> None:
    if pid <= 0 or pid == os.getpid():
        return
    try:
        if os.name == "nt":
            _run_hidden(["taskkill", "/PID", str(pid), "/T", "/F"], timeout=6)
        else:
            os.kill(pid, signal.SIGTERM)
    except Exception:
        pass


def stop_processes(state_dir: str) -> None:
    try:
        info_path = Path(state_dir) / "control_center.json"
        if info_path.exists():
            meta = json.loads(info_path.read_text(encoding="utf-8-sig"))
            if isinstance(meta, dict):
                _kill_pid(int(meta.get("pid") or 0))
    except Exception:
        pass
    try:
        if os.name == "nt":
            _run_hidden(["taskkill", "/IM", "CmTray.exe", "/F"], timeout=6)
    except Exception:
        pass
    time.sleep(0.6)


def backup_root(root_dir: Path, backup_dir: Path) -> None:
    if backup_dir.exists():
        shutil.rmtree(backup_dir)
    backup_dir.parent.mkdir(parents=True, exist_ok=True)

    def _ignore(_dir, names):
        return [n for n in names if n in EXCLUDED_BACKUP_NAMES]

    shutil.copytree(root_dir, backup_dir, ignore=_ignore, symlinks=False)


def _copy_payload(payload_dir: Path, root_dir: Path) -> None:
    created_files = []
    created_dirs = []
    try:
        for src in sorted(payload_dir.rglob("*")):
            if src.is_symlink():
                raise ValueError(f"Refusing symlink in staged payload: {src}")
            rel = src.relative_to(payload_dir)
            dest = root_dir / rel
            if src.is_dir():
                if not dest.exists():
                    dest.mkdir(parents=True, exist_ok=True)
                    created_dirs.append(dest)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            existed = dest.exists()
            shutil.copy2(src, dest)
            if not existed:
                created_files.append(dest)
    except Exception:
        for path in reversed(created_files):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        for d in reversed(sorted(created_dirs, key=lambda p: len(p.parts))):
            try:
                d.rmdir()
            except OSError:
                pass
        raise


def _rollback(root_dir: Path, backup_dir: Path) -> None:
    try:
        shutil.copytree(backup_dir, root_dir, dirs_exist_ok=True, symlinks=False)
    except Exception:
        pass


def sync_skills_after_update(state_dir: Path, root_dir: Path) -> None:
    try:
        python_exe = sys.executable
        env = dict(os.environ)
        env["CM_STATE_DIR"] = str(state_dir)
        env["PYTHONPATH"] = f"{root_dir}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
        subprocess.run(
            [python_exe, "-m", "cm_mcp", "sync-skills", "--clients", "configured"],
            cwd=str(root_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
            creationflags=(CREATE_NO_WINDOW if os.name == "nt" else 0),
        )
    except Exception:
        pass


def restart_services(state_dir: Path, root_dir: Path, port: int) -> None:
    env = dict(os.environ)
    env["CM_STATE_DIR"] = str(state_dir)
    env["PYTHONPATH"] = f"{root_dir}{os.pathsep}{env.get('PYTHONPATH', '')}".rstrip(os.pathsep)
    flags = CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        subprocess.Popen(
            [
                sys.executable,
                "-m",
                "cm_mcp",
                "control-center",
                "--state-dir",
                str(state_dir),
                "--port",
                str(port),
            ],
            cwd=str(root_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    except Exception:
        pass
    url = ""
    deadline = time.time() + 4.0
    info_path = state_dir / "control_center.json"
    while time.time() < deadline:
        try:
            if info_path.exists():
                meta = json.loads(info_path.read_text(encoding="utf-8-sig"))
                if isinstance(meta, dict) and meta.get("url"):
                    url = str(meta["url"])
                    break
        except Exception:
            pass
        time.sleep(0.15)
    tray = root_dir / "engine" / "CmTray" / "bin" / "Release" / "net9.0-windows" / "CmTray.exe"
    if tray.exists():
        cmd = [str(tray), "--state-dir", str(state_dir), "--stay-open"]
        if url:
            cmd += ["--url", url]
        try:
            subprocess.Popen(
                cmd,
                cwd=str(root_dir),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
        except Exception:
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--root-dir", required=True)
    parser.add_argument("--payload-dir", required=True)
    parser.add_argument("--staging-dir", required=True)
    parser.add_argument("--old-version", required=True)
    parser.add_argument("--new-version", required=True)
    parser.add_argument("--port", type=int, default=38452)
    args = parser.parse_args()

    state_dir = Path(args.state_dir)
    root_dir = Path(args.root_dir)
    payload_dir = Path(args.payload_dir)
    old_version = str(args.old_version).lstrip("vV")
    new_version = str(args.new_version).lstrip("vV")
    backup_dir = state_dir / "updates" / "backup" / f"v{old_version}"
    state_path = state_dir / "update_state.json"
    result_path = state_dir / "updates" / "apply_result.json"

    def _finish(ok: bool, status: str, detail: str = "", rolled_back: bool = False) -> int:
        result = {
            "ok": bool(ok),
            "status": status,
            "detail": str(detail)[:400],
            "version": new_version,
            "oldVersion": old_version,
            "rolledBack": bool(rolled_back),
            "completedAt": time.time(),
        }
        try:
            _atomic_write_json(result_path, result)
        except Exception:
            pass
        try:
            cur = {}
            if state_path.exists():
                parsed = json.loads(state_path.read_text(encoding="utf-8-sig"))
                if isinstance(parsed, dict):
                    cur = parsed
            cur.update(
                {
                    "ok": bool(ok),
                    "status": "UPDATED" if ok else status,
                    "currentVersion": new_version,
                    "lastAppliedVersion": new_version,
                    "lastAppliedAt": time.time(),
                    "lastApplyOk": bool(ok),
                }
            )
            if ok:
                cur["updateAvailable"] = False
            _atomic_write_json(state_path, cur)
        except Exception:
            pass
        return 0 if ok else 1

    if not payload_dir.is_dir():
        return _finish(False, "STAGED_UPDATE_NOT_FOUND")
    try:
        send_engine_shutdown(str(state_dir), str(root_dir))
        stop_processes(str(state_dir))
        backup_root(root_dir, backup_dir)
        try:
            _copy_payload(payload_dir, root_dir)
        except Exception as exc:
            _rollback(root_dir, backup_dir)
            return _finish(False, "APPLY_FAILED_ROLLED_BACK", str(exc), rolled_back=True)
        sync_skills_after_update(state_dir, root_dir)
        restart_services(state_dir, root_dir, int(args.port))
        return _finish(True, "UPDATED")
    except Exception as exc:
        try:
            if backup_dir.exists():
                _rollback(root_dir, backup_dir)
        except Exception:
            pass
        return _finish(False, "APPLY_FAILED", str(exc), rolled_back=True)


if __name__ == "__main__":
    sys.exit(main())
'''


def _validate_staged_payload(payload_dir: Path) -> Tuple[bool, int, str]:
    if not payload_dir.is_dir():
        return False, 0, "Staged payload directory not found."
    count = 0
    root_resolved = payload_dir.resolve()
    try:
        for path in payload_dir.rglob("*"):
            if path.is_symlink():
                return False, count, f"Symlink not allowed in staged payload: {path}"
            try:
                path.resolve().relative_to(root_resolved)
            except ValueError:
                return False, count, f"Payload path escapes staging: {path}"
            if path.is_file():
                rel = path.relative_to(payload_dir)
                if any(part.lower() in _FORBIDDEN_ZIP_SEGMENTS for part in rel.parts):
                    return False, count, f"Forbidden path in staged payload: {rel}"
                count += 1
    except OSError as exc:
        return False, count, str(exc)
    if count == 0:
        return False, 0, "Staged payload is empty."
    return True, count, ""


def apply_staged_update(
    state_dir: Path,
    root_dir: Path,
    version: str,
    *,
    dry_run: bool = False,
    port: int = 38452,
) -> Dict[str, Any]:
    sd = Path(state_dir)
    root = Path(root_dir)
    ver_norm = _normalize_version(version)
    try:
        install_kind = detect_install_kind(root)
    except Exception:
        install_kind = "mcp_zip"

    if install_kind == "git":
        return {
            "ok": False,
            "status": "GIT_CHECKOUT_PROTECTED",
            "installKind": install_kind,
            "detail": "Git checkouts are updated with git pull; in-place self-update is disabled.",
        }
    if has_system_profile():
        return {
            "ok": False,
            "status": "SYSTEM_PROFILE_LOCKED",
            "installKind": install_kind,
            "detail": "A system-wide ProgramData policy profile locks self-update.",
        }
    if not ver_norm or any(ch in ver_norm for ch in ("/", "\\", "..")):
        return {"ok": False, "status": "INVALID_VERSION", "detail": "A valid release version is required."}

    updates_dir = sd / "updates"
    staging_dir = updates_dir / "staging" / f"v{ver_norm}"
    payload_dir = staging_dir / "payload"
    valid, file_count, err = _validate_staged_payload(payload_dir)
    if not valid:
        status = "STAGED_UPDATE_NOT_FOUND" if not payload_dir.is_dir() else "STAGED_UPDATE_INVALID"
        return {
            "ok": False,
            "status": status,
            "version": ver_norm,
            "installKind": install_kind,
            "stagingDir": str(staging_dir),
            "payloadDir": str(payload_dir),
            "detail": err,
        }

    backup_dir = updates_dir / "backup" / f"v{str(__version__).lstrip('vV')}"
    if dry_run:
        return {
            "ok": True,
            "status": "DRY_RUN_READY",
            "dryRun": True,
            "ready": True,
            "version": ver_norm,
            "installKind": install_kind,
            "stagingDir": str(staging_dir),
            "payloadDir": str(payload_dir),
            "backupDir": str(backup_dir),
            "fileCount": file_count,
            "detail": "Staged payload verified; no files were modified.",
        }

    helper_path = updates_dir / "apply_update.py"
    try:
        helper_path.parent.mkdir(parents=True, exist_ok=True)
        helper_path.write_text(_APPLY_UPDATE_SCRIPT, encoding="utf-8")
    except Exception as exc:
        return {
            "ok": False,
            "status": "HELPER_WRITE_FAILED",
            "version": ver_norm,
            "installKind": install_kind,
            "detail": str(exc)[:240],
        }

    cmd = [
        sys.executable,
        str(helper_path),
        "--state-dir",
        str(sd),
        "--root-dir",
        str(root),
        "--payload-dir",
        str(payload_dir),
        "--staging-dir",
        str(staging_dir),
        "--old-version",
        str(__version__),
        "--new-version",
        ver_norm,
        "--port",
        str(int(port)),
    ]
    creationflags = 0x08000000 if os.name == "nt" else 0
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(sd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception as exc:
        return {
            "ok": False,
            "status": "APPLY_SPAWN_FAILED",
            "version": ver_norm,
            "installKind": install_kind,
            "detail": str(exc)[:240],
        }
    return {
        "ok": True,
        "status": "UPDATE_APPLYING",
        "dryRun": False,
        "version": ver_norm,
        "installKind": install_kind,
        "pid": getattr(proc, "pid", None),
        "helperPath": str(helper_path),
        "backupDir": str(backup_dir),
        "stagingDir": str(staging_dir),
        "payloadDir": str(payload_dir),
        "fileCount": file_count,
        "port": int(port),
    }
