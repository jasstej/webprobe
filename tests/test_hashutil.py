"""hashutil: published MurmurHash3 x86_32 known-answer vectors (ADR-017).

Vector provenance (all published, cross-checked where noted):

- SMHasher ``VerificationTest`` / antlr Swift ``MurmurHashTests``:
  ``"abc"`` seed 0 → ``0xB3DD93FA``, ``"abcdbcdec…mnopnopq"`` seed 0 →
  ``0xEE925B90``; seed ``0x9747B28C`` vectors for ``"a"``/``"aaaa"``/
  ``"Hello, world!"``.
- scikit-learn ``test_murmurhash.py`` (signed): ``b"foo"`` seed 0 →
  ``-156908512``, seed 42 → ``-1322301282``.
- Firebase crashlytics ``murmurhash3.test.ts`` (server vectors): ``""`` → 0,
  ``"hello"`` → ``0x248BFA47`` (also 613153351, matching the emailengine
  recorded vector), pangram → ``0x2E4FF723``, ``"\\x00"`` → ``0x514E28B7``.
"""

from __future__ import annotations

import base64

from webprobe.hashutil import favicon_hash, murmur3_32

_U32 = 0x100000000

# (data, seed, expected signed hash)
VECTORS: list[tuple[bytes, int, int]] = [
    (b"", 0, 0),  # SMHasher: empty input, seed 0 → 0
    (b"\x00", 0, 0x514E28B7),  # firebase server vector
    (b"hello", 0, 0x248BFA47),  # 613153351 — firebase + emailengine
    (b"foo", 0, -156908512),  # scikit-learn (negative signed case)
    (b"foo", 42, -1322301282),  # scikit-learn seed variation
    (b"abc", 0, 0xB3DD93FA - _U32),  # SMHasher + emailengine (3017643002 unsigned)
    (b"abc", 0x9747B28C, 0xC84A62DD - _U32),  # SMHasher verification test
    (b"a", 0x9747B28C, 0x7FA09EA6),  # SMHasher verification test
    (b"aaaa", 0x9747B28C, 0x5A97808A),  # one full chunk
    (b"Hello, world!", 0x9747B28C, 0x24884CBA),  # SMHasher verification test
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        0,
        0xEE925B90 - _U32,
    ),  # 56-byte multi-block input
    (b"The quick brown fox jumps over the lazy dog", 0, 0x2E4FF723),  # 3 sources
    (b"abcd", 0x9747B28C, 0xF0478627 - _U32),  # endian order within chunks
]


def test_known_answer_vectors() -> None:
    for data, seed, expected in VECTORS:
        assert murmur3_32(data, seed) == expected, f"murmur3_32({data!r}, {seed}) != {expected}"


def test_empty_string_seed_zero_is_zero() -> None:
    assert murmur3_32(b"") == 0


def test_negative_hash_case() -> None:
    result = murmur3_32(b"foo")
    assert result < 0, "b'foo' seed 0 must produce a negative signed hash"
    assert result == -156908512


def test_result_always_signed_32bit() -> None:
    for length in range(0, 40):
        value = murmur3_32(b"x" * length, seed=length)
        assert -(2**31) <= value < 2**31


def test_seed_changes_output() -> None:
    assert murmur3_32(b"hello", 0) != murmur3_32(b"hello", 1)


def test_favicon_hash_is_decimal_string_of_base64_mmh3() -> None:
    icon = b"\x00\x01\x02favicon-bytes"
    expected = str(murmur3_32(base64.b64encode(icon)))
    assert favicon_hash(icon) == expected
    assert favicon_hash(icon).lstrip("-").isdigit()


def test_favicon_hash_deterministic() -> None:
    icon = b"icon-bytes"
    assert favicon_hash(icon) == favicon_hash(icon)
