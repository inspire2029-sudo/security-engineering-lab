from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from urllib.parse import urlparse

from .headers import HeaderCheck, inspect_headers, validate_url
from .tls import TLSCertificate, inspect_certificate


@dataclass(frozen=True)
class SiteSecurityReport:
    url: str
    headers: list[HeaderCheck]
    certificate: TLSCertificate | None


def inspect_site(url: str, timeout: float = 10.0) -> SiteSecurityReport:
    validate_url(url)

    if not isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite number greater than zero")

    headers = inspect_headers(url, timeout=timeout)
    is_https = urlparse(url).scheme == "https"
    certificate = inspect_certificate(url, timeout=timeout) if is_https else None

    return SiteSecurityReport(
        url=url,
        headers=headers,
        certificate=certificate,
    )
