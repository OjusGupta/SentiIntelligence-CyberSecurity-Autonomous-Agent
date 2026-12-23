"""Deterministic Indicator of Compromise (IOC) extraction and validation."""

import ipaddress
import re
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field

IOCType = Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]
IOCValidationStatus = Literal["valid_external", "valid_private_or_reserved", "invalid"]


class IOC(BaseModel):
    """Structured Indicator of Compromise extracted from alert data."""

    value: str = Field(..., min_length=1, description="Original indicator value as observed.")
    type: IOCType = Field(..., description="Detected indicator type.")
    normalized_value: str = Field(..., min_length=1, description="Normalized canonical representation.")
    source_field: str = Field(..., min_length=1, description="Alert field path where the IOC was found.")
    validation_status: IOCValidationStatus = Field(
        ...,
        description="Whether the indicator is externally queryable, private/reserved, or invalid.",
    )


_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+", re.IGNORECASE)
_SHA256_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")
_SHA1_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])")
_MD5_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])")
_IPV4_CANDIDATE_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])"
)
_DOMAIN_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9@._\-/])(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![A-Za-z0-9\-_/])"
)

_NON_DOMAIN_TLDS: frozenset[str] = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "bat",
        "ps1",
        "psm1",
        "vbs",
        "js",
        "sh",
        "py",
        "json",
        "log",
        "txt",
        "csv",
        "pdf",
        "zip",
        "tar",
        "gz",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "xml",
        "yaml",
        "yml",
        "ini",
        "cfg",
        "conf",
        "tmp",
        "bin",
    }
)

_RESERVED_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".internal",
    ".localhost",
    ".invalid",
    ".example",
)

_TRAILING_PUNCT = ".,;:!?\"'()[]{}"


def _classify_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> IOCValidationStatus:
    """Classify an IP address as external vs private/reserved.

    RFC 5737 documentation/test ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    are marked ``is_private`` or ``is_reserved`` in Python's ipaddress module.
    """
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return "valid_private_or_reserved"
    return "valid_external"


def _is_valid_domain(candidate: str) -> bool:
    """Validate domain syntax strictly."""
    domain = candidate.lower().rstrip(".")
    if len(domain) > 253 or "." not in domain:
        return False
    labels = domain.split(".")
    tld = labels[-1]
    if tld in _NON_DOMAIN_TLDS:
        return False
    if not tld.isalpha() or len(tld) < 2:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[a-z0-9\-]+", label):
            return False
    return True


def _classify_domain(domain: str) -> IOCValidationStatus:
    lowered = domain.lower().rstrip(".")
    if lowered == "localhost" or any(lowered.endswith(suffix) for suffix in _RESERVED_DOMAIN_SUFFIXES):
        return "valid_private_or_reserved"
    return "valid_external"


def _normalize_url(raw_url: str) -> tuple[str, IOCValidationStatus] | None:
    """Safely parse and normalize an HTTP/HTTPS URL."""
    cleaned = raw_url.rstrip(_TRAILING_PUNCT)
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        return None
    host = parts.hostname.lower()

    # Check if URL host is a private/reserved IP or reserved domain.
    status: IOCValidationStatus = "valid_external"
    try:
        ip_obj = ipaddress.ip_address(host)
        status = _classify_ip(ip_obj)
    except ValueError:
        if not _is_valid_domain(host):
            return None
        status = _classify_domain(host)

    # Rebuild normalized URL without fragment.
    netloc = host
    if ":" in host:
        netloc = f"[{host}]"
    if parts.port is not None:
        default_port = (scheme == "http" and parts.port == 80) or (
            scheme == "https" and parts.port == 443
        )
        if not default_port:
            netloc = f"{netloc}:{parts.port}"
    normalized = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return normalized, status


def validate_ioc_value(value: str, ioc_type: IOCType, source_field: str = "manual") -> IOC:
    """Validate a single candidate value for a given IOC type."""
    raw = value.strip()
    if ioc_type in {"ipv4", "ipv6"}:
        try:
            ip_obj = ipaddress.ip_address(raw)
            actual_type: IOCType = "ipv4" if isinstance(ip_obj, ipaddress.IPv4Address) else "ipv6"
            if actual_type != ioc_type:
                return IOC(
                    value=raw,
                    type=ioc_type,
                    normalized_value=raw,
                    source_field=source_field,
                    validation_status="invalid",
                )
            return IOC(
                value=raw,
                type=actual_type,
                normalized_value=str(ip_obj),
                source_field=source_field,
                validation_status=_classify_ip(ip_obj),
            )
        except ValueError:
            return IOC(
                value=raw,
                type=ioc_type,
                normalized_value=raw,
                source_field=source_field,
                validation_status="invalid",
            )

    if ioc_type in {"md5", "sha1", "sha256"}:
        expected_len = {"md5": 32, "sha1": 40, "sha256": 64}[ioc_type]
        lowered = raw.lower()
        is_valid = len(lowered) == expected_len and bool(re.fullmatch(r"[a-f0-9]+", lowered))
        return IOC(
            value=raw,
            type=ioc_type,
            normalized_value=lowered,
            source_field=source_field,
            validation_status="valid_external" if is_valid else "invalid",
        )

    if ioc_type == "url":
        result = _normalize_url(raw)
        if result is None:
            return IOC(
                value=raw,
                type="url",
                normalized_value=raw,
                source_field=source_field,
                validation_status="invalid",
            )
        normalized, status = result
        return IOC(
            value=raw,
            type="url",
            normalized_value=normalized,
            source_field=source_field,
            validation_status=status,
        )

    # domain
    lowered_domain = raw.lower().rstrip(".")
    if not _is_valid_domain(lowered_domain):
        return IOC(
            value=raw,
            type="domain",
            normalized_value=lowered_domain,
            source_field=source_field,
            validation_status="invalid",
        )
    return IOC(
        value=raw,
        type="domain",
        normalized_value=lowered_domain,
        source_field=source_field,
        validation_status=_classify_domain(lowered_domain),
    )


def _extract_from_text(text: str, source_field: str) -> list[IOC]:
    """Extract IOCs from a plain string without double-matching nested spans."""
    found: list[IOC] = []
    masked = text

    # 1. URLs first so their hostnames/IPs aren't duplicated as standalone IOCs.
    for match in _URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(_TRAILING_PUNCT)
        normalized = _normalize_url(raw_url)
        if normalized is not None:
            norm_url, status = normalized
            found.append(
                IOC(
                    value=raw_url,
                    type="url",
                    normalized_value=norm_url,
                    source_field=source_field,
                    validation_status=status,
                )
            )
            masked = masked.replace(match.group(0), " " * len(match.group(0)))

    # 2. Hashes (longest to shortest so SHA-256 isn't re-matched as SHA-1/MD5).
    for hash_type, regex in (
        ("sha256", _SHA256_RE),
        ("sha1", _SHA1_RE),
        ("md5", _MD5_RE),
    ):
        for match in regex.finditer(masked):
            raw_hash = match.group(0)
            found.append(
                IOC(
                    value=raw_hash,
                    type=hash_type,  # type: ignore[arg-type]
                    normalized_value=raw_hash.lower(),
                    source_field=source_field,
                    validation_status="valid_external",
                )
            )
            masked = masked.replace(raw_hash, " " * len(raw_hash))

    # 3. IPv4 addresses.
    for match in _IPV4_CANDIDATE_RE.finditer(masked):
        raw_ip = match.group(0)
        try:
            ip_obj = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        found.append(
            IOC(
                value=raw_ip,
                type="ipv4",
                normalized_value=str(ip_obj),
                source_field=source_field,
                validation_status=_classify_ip(ip_obj),
            )
        )
        masked = masked.replace(raw_ip, " " * len(raw_ip))

    # 4. IPv6 addresses.
    for match in _IPV6_CANDIDATE_RE.finditer(masked):
        raw_ip = match.group(0).strip(":") if match.group(0).count(":") < 2 else match.group(0)
        try:
            ip_obj = ipaddress.IPv6Address(raw_ip)
        except ValueError:
            continue
        found.append(
            IOC(
                value=raw_ip,
                type="ipv6",
                normalized_value=str(ip_obj),
                source_field=source_field,
                validation_status=_classify_ip(ip_obj),
            )
        )
        masked = masked.replace(raw_ip, " " * len(raw_ip))

    # 5. Domains.
    for match in _DOMAIN_CANDIDATE_RE.finditer(masked):
        raw_domain = match.group(0)
        if not _is_valid_domain(raw_domain):
            continue
        lowered = raw_domain.lower().rstrip(".")
        found.append(
            IOC(
                value=raw_domain,
                type="domain",
                normalized_value=lowered,
                source_field=source_field,
                validation_status=_classify_domain(lowered),
            )
        )

    return found


def _walk_value(value: Any, source_field: str) -> list[IOC]:
    """Recursively extract IOCs from nested dicts, lists, and strings."""
    if isinstance(value, str):
        return _extract_from_text(value, source_field)
    if isinstance(value, dict):
        collected: list[IOC] = []
        for key, item in value.items():
            if isinstance(key, str) and key.startswith("_"):
                continue
            child_field = f"{source_field}.{key}"
            collected.extend(_walk_value(item, child_field))
        return collected
    if isinstance(value, (list, tuple)):
        collected = []
        for index, item in enumerate(value):
            collected.extend(_walk_value(item, f"{source_field}[{index}]"))
        return collected
    return []


def extract_iocs(
    alert: dict[str, Any],
    investigation: dict[str, Any] | None = None,
) -> list[IOC]:
    """Extract, validate, normalize, and deduplicate IOCs from an alert and investigation."""
    candidates: list[IOC] = []

    for field in ("source_ip", "destination_ip", "title", "description"):
        val = alert.get(field)
        if isinstance(val, str) and val.strip():
            candidates.extend(_extract_from_text(val, field))

    raw_event = alert.get("raw_event")
    if isinstance(raw_event, dict):
        candidates.extend(_walk_value(raw_event, "raw_event"))

    if isinstance(investigation, dict):
        findings = investigation.get("findings")
        if isinstance(findings, list):
            for idx, finding in enumerate(findings):
                if isinstance(finding, dict) and finding.get("evidence"):
                    candidates.extend(
                        _walk_value(finding["evidence"], f"investigation.findings[{idx}].evidence")
                    )

    # Deduplicate by (type, normalized_value) preserving first observed occurrence.
    deduped: list[IOC] = []
    seen: set[tuple[IOCType, str]] = set()
    for ioc in candidates:
        key = (ioc.type, ioc.normalized_value)
        if key not in seen:
            seen.add(key)
            deduped.append(ioc)
    return deduped
