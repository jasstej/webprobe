"""Pure-Python MurmurHash3 x86_32 for favicon hashing (ADR-017).

No ``mmh3`` dependency: stdlib only, ~40 lines, validated against published
known-answer vectors in ``tests/test_hashutil.py``.

Hash convention (ADR-017, Shodan-compatible): ``mmh3(base64(icon_bytes))``
with seed 0, returned as a *signed* 32-bit decimal string — the same value
public favicon-hash datasets use, so fingerprint authors hash identically.
"""

from __future__ import annotations

import base64
from typing import Final

_C1: Final[int] = 0xCC9E2D51
_C2: Final[int] = 0x1B873593
_MASK32: Final[int] = 0xFFFFFFFF


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32; returns the signed 32-bit hash (like mmh3.hash)."""
    length = len(data)
    h: int = seed & _MASK32

    # body — 4-byte little-endian blocks
    end = length - (length % 4)
    for i in range(0, end, 4):
        k = int.from_bytes(data[i : i + 4], "little")
        k = (k * _C1) & _MASK32
        k = ((k << 15) | (k >> 17)) & _MASK32
        k = (k * _C2) & _MASK32
        h ^= k
        h = ((h << 13) | (h >> 19)) & _MASK32
        h = (h * 5 + 0xE6546B64) & _MASK32

    # tail — 0-3 remaining bytes
    tail = data[end:]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * _C1) & _MASK32
        k1 = ((k1 << 15) | (k1 >> 17)) & _MASK32
        k1 = (k1 * _C2) & _MASK32
        h ^= k1

    # finalization mix
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK32
    h ^= h >> 16

    # signed 32-bit (mmh3.hash default / Shodan convention)
    return h - 0x100000000 if h >= 0x80000000 else h


def favicon_hash(icon_bytes: bytes) -> str:
    """Shodan-compatible favicon hash: decimal string of mmh3(base64(icon))."""
    return str(murmur3_32(base64.b64encode(icon_bytes)))
