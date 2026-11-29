from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from urllib.parse import urlparse

import requests


@dataclass(frozen=True)
class HeaderCheck:
    name: str
    present: bool
    value: str | None


RECOMMENDED_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)


def validate_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        valid_scheme = parsed.scheme in {"http", "https"}
        valid_host = bool(parsed.hostname)
        # Accessing .port validates that an explicit port is numeric and in range.
        parsed.port
    except ValueError as exc:
        raise ValueError(
            "URL must include a valid http or https scheme, hostname, and port"
        ) from exc

    if not valid_scheme or not valid_host:
        raise ValueError(
            "URL must include a valid http or https scheme and hostname"
        )

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not include embedded credentials")

    return url


def inspect_headers(url: str, timeout: float = 10.0) -> list[HeaderCheck]:
    validate_url(url)

    if not isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite number greater than zero")

    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise RuntimeError(f"HTTP request failed: {exc}") from exc

    return [
        HeaderCheck(
            name=name,
            present=name in response.headers,
            value=response.headers.get(name),
        )
        for name in RECOMMENDED_HEADERS
    ]
