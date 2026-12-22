"""Minimal pure-Python Ed25519 (RFC 8032) used by the self-updater and release signer.

Zero third-party dependencies: only the Python standard library is used so the
updater can verify detached signatures in every installation mode.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from typing import Optional, Tuple, Union

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)

Point = Tuple[int, int, int, int]
_IDENTITY: Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    x2 = ((y2 - 1) * pow((_D * y2 + 1) % _P, _P - 2, _P)) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_add(p: Point, q: Point) -> Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(k: int, point: Point) -> Point:
    if k < 0:
        raise ValueError("Scalar must be non-negative.")
    result = _IDENTITY
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
if _BX is None:  # pragma: no cover - mathematical invariant
    raise RuntimeError("Failed to initialize Ed25519 base point.")
_BASE: Point = (_BX, _BY, 1, (_BX * _BY) % _P)


def _point_decode(data: bytes) -> Point:
    if len(data) != 32:
        raise ValueError("Ed25519 point encoding must be 32 bytes.")
    raw = int.from_bytes(data, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        raise ValueError("Invalid Ed25519 point encoding.")
    return (x, y, 1, (x * y) % _P)


def _point_encode(point: Point) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _P - 2, _P)
    x = (x * z_inv) % _P
    y = (y * z_inv) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _secret_expand(seed: bytes) -> Tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes.")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte private seed."""
    seed = bytes(seed)
    scalar, _prefix = _secret_expand(seed)
    return _point_encode(_scalar_mult(scalar, _BASE))


def sign(seed: bytes, message: bytes) -> bytes:
    """Create a 64-byte detached Ed25519 signature (RFC 8032)."""
    seed = bytes(seed)
    message = bytes(message)
    scalar, prefix = _secret_expand(seed)
    public_key = _point_encode(_scalar_mult(scalar, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _point_encode(_scalar_mult(r, _BASE))
    k = int.from_bytes(
        hashlib.sha512(r_encoded + public_key + message).digest(), "little"
    ) % _L
    s = (r + k * scalar) % _L
    return r_encoded + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte detached Ed25519 signature. Returns False on any error."""
    try:
        public_key = bytes(public_key)
        message = bytes(message)
        signature = bytes(signature)
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a_point = _point_decode(public_key)
        r_encoded = signature[:32]
        r_point = _point_decode(r_encoded)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(
            hashlib.sha512(r_encoded + public_key + message).digest(), "little"
        ) % _L
        left = _scalar_mult(s, _BASE)
        right = _point_add(r_point, _scalar_mult(k, a_point))
        return hmac.compare_digest(_point_encode(left), _point_encode(right))
    except (ValueError, TypeError, OverflowError):
        return False


def encode_signature(signature: bytes) -> str:
    """Encode a 64-byte signature as base64 text with a trailing newline."""
    sig = bytes(signature)
    if len(sig) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes.")
    return base64.b64encode(sig).decode("ascii") + "\n"


def decode_signature(raw: Union[bytes, bytearray, str]) -> Optional[bytes]:
    """Decode a detached signature stored as base64 text, hex, or raw 64 bytes."""
    try:
        if isinstance(raw, str):
            data = raw.encode("ascii", errors="strict")
        else:
            data = bytes(raw)
    except (TypeError, UnicodeError):
        return None
    if len(data) == 64:
        return data
    try:
        text = data.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        return None
    compact = "".join(text.split())
    if len(compact) == 128 and all(ch in "0123456789abcdefABCDEF" for ch in compact):
        try:
            sig = bytes.fromhex(compact)
        except ValueError:
            return None
        return sig if len(sig) == 64 else None
    if not compact:
        return None
    try:
        sig = base64.b64decode(compact, validate=True)
    except (ValueError, TypeError, binascii.Error):
        return None
    return sig if len(sig) == 64 else None
