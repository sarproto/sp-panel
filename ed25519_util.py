"""Pure-Python stdlib RFC 8032 Ed25519 key generation and certificate fingerprint helpers."""
import base64
import hashlib
import os
from urllib.parse import quote, urlencode

_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _ed_add(p, q):
    a = ((p[1] - p[0]) * (q[1] - q[0])) % _P
    b = ((p[1] + p[0]) * (q[1] + q[0])) % _P
    c = (2 * _D * p[3] * q[3]) % _P
    d = (2 * p[2] * q[2]) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(p, e: int):
    q = (0, 1, 1, 0)
    cur = p
    while e > 0:
        if e & 1:
            q = _ed_add(q, cur)
        cur = _ed_add(cur, cur)
        e >>= 1
    return q


def derive_public_key(seed_hex: str) -> str:
    seed = bytes.fromhex(seed_hex.strip())
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes (64 hex chars).")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    s = int.from_bytes(h[:32], "little")
    x, y, z, _ = _scalar_mult(_B, s)
    zinv = pow(z, _P - 2, _P)
    rx = (x * zinv) % _P
    ry = (y * zinv) % _P
    out = bytearray(ry.to_bytes(32, "little"))
    if rx & 1:
        out[31] |= 0x80
    return out.hex()


def generate_keypair() -> tuple[str, str]:
    seed = os.urandom(32).hex()
    return seed, derive_public_key(seed)


def pem_leaf_sha256(pem_text: str) -> str:
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start = pem_text.find(begin)
    stop = pem_text.find(end, start + len(begin)) if start >= 0 else -1
    if start < 0 or stop < 0:
        raise ValueError("PEM certificate block not found.")
    der = base64.b64decode("".join(pem_text[start + len(begin):stop].split()))
    return hashlib.sha256(der).hexdigest()


def build_saturn_uri(
    addresses: list[str],
    sni: str,
    pin_sha256: str | None = None,
    device_key: str | None = None,
    transport: str = "auto",
    stealth: bool = True,
    padding: bool = True,
    name: str | None = None,
    dns: list[str] | None = None,
) -> str:
    params = [("addr", ",".join(addresses)), ("sni", sni)]
    if pin_sha256:
        params.append(("pin", pin_sha256.strip().lower()))
    if device_key:
        params.append(("key", device_key.strip().lower()))
    params.append(("transport", transport))
    params.append(("stealth", "1" if stealth else "0"))
    params.append(("pad", "1" if padding else "0"))
    if dns:
        params.append(("dns", ",".join(dns)))
    uri = "saturn://v1?" + urlencode(params)
    if name:
        uri += "#" + quote(name.strip(), safe="")
    return uri
