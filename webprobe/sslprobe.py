"""TLS probe helper (not a stage): stdlib ssl/socket handshake in a thread (ADR-014).

Extracts negotiated protocol/cipher and certificate validity/subject/SAN when
verification succeeds. On verification failure returns the verification error
text (expired / hostname mismatch / self-signed / chain) so the audit stage can
rank the finding without a cryptography dependency.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TlsInfo:
    version: str | None
    cipher: str | None
    not_before: str | None
    not_after: str | None
    subject: str | None
    sans: tuple[str, ...]
    verification_error: str | None


def probe_tls(host: str, port: int, timeout: float) -> TlsInfo:
    """One verified handshake; returns verification error instead of raising."""
    context = ssl.create_default_context()
    try:
        return _handshake(host, port, timeout, context)
    except ssl.SSLCertVerificationError as exc:
        return TlsInfo(
            version=None,
            cipher=None,
            not_before=None,
            not_after=None,
            subject=None,
            sans=(),
            verification_error=exc.verify_message or str(exc),
        )
    except (OSError, ssl.SSLError) as exc:
        return TlsInfo(
            version=None,
            cipher=None,
            not_before=None,
            not_after=None,
            subject=None,
            sans=(),
            verification_error=str(exc),
        )


def supports_protocol(
    host: str,
    port: int,
    timeout: float,
    version: ssl.TLSVersion,
) -> bool:
    """True if the peer completes a handshake constrained to ``version``."""
    context = ssl.create_default_context()
    context.minimum_version = version
    context.maximum_version = version
    try:
        _handshake(host, port, timeout, context)
        return True
    except OSError, ssl.SSLError:
        return False


def weak_protocols() -> tuple[tuple[ssl.TLSVersion, str], ...]:
    """Obsolete protocol versions the audit probes for (TLS 1.0/1.1)."""
    return ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1"))


def _handshake(
    host: str,
    port: int,
    timeout: float,
    context: ssl.SSLContext,
) -> TlsInfo:
    raw = socket.create_connection((host, port), timeout=timeout)
    tls = context.wrap_socket(raw, server_hostname=host)
    try:
        cert = tls.getpeercert() or {}
        cipher = tls.cipher()
        sans_entries = cert.get("subjectAltName", ())
        sans: list[str] = []
        if isinstance(sans_entries, tuple):
            for entry in sans_entries:
                if not isinstance(entry, tuple) or len(entry) != 2:
                    continue
                key, value = entry
                if key == "DNS" and isinstance(value, str):
                    sans.append(value)
        return TlsInfo(
            version=tls.version(),
            cipher=cipher[0] if cipher else None,
            not_before=_string_value(cert, "notBefore"),
            not_after=_string_value(cert, "notAfter"),
            subject=_format_subject(cert.get("subject", ())),
            sans=tuple(sans),
            verification_error=None,
        )
    finally:
        tls.close()
        raw.close()


def _string_value(cert: object, key: str) -> str | None:
    if not isinstance(cert, dict):
        return None
    value = cert.get(key)
    return value if isinstance(value, str) else None


def _format_subject(rdns: object) -> str | None:
    if not isinstance(rdns, tuple):
        return None
    parts: list[str] = []
    for entry in rdns:
        if not isinstance(entry, tuple) or len(entry) != 2:
            continue
        key, value = entry
        if isinstance(key, str) and isinstance(value, str):
            parts.append(f"{key}={value}")
    return "/".join(parts) or None
