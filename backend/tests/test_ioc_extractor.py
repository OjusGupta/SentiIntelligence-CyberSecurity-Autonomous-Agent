"""Unit tests for deterministic IOC extraction and validation."""

from app.services.ioc_extractor import extract_iocs, validate_ioc_value


def test_extract_ipv4_public_and_private() -> None:
    alert = {
        "source_ip": "10.0.0.15",
        "destination_ip": "8.8.8.8",
        "title": "Connection check",
        "description": "Traffic from 127.0.0.1 and 1.1.1.1 observed.",
    }
    iocs = extract_iocs(alert)
    by_val = {ioc.normalized_value: ioc for ioc in iocs}

    assert by_val["8.8.8.8"].type == "ipv4"
    assert by_val["8.8.8.8"].validation_status == "valid_external"
    assert by_val["1.1.1.1"].validation_status == "valid_external"
    assert by_val["10.0.0.15"].validation_status == "valid_private_or_reserved"
    assert by_val["127.0.0.1"].validation_status == "valid_private_or_reserved"


def test_extract_ipv6() -> None:
    alert = {
        "title": "IPv6 event",
        "description": "Observed public 2606:4700:4700::1111 and loopback ::1.",
    }
    iocs = extract_iocs(alert)
    by_val = {ioc.normalized_value: ioc for ioc in iocs}

    assert "2606:4700:4700::1111" in by_val
    assert by_val["2606:4700:4700::1111"].type == "ipv6"
    assert by_val["2606:4700:4700::1111"].validation_status == "valid_external"
    assert by_val["::1"].validation_status == "valid_private_or_reserved"


def test_extract_domain_and_exclude_filenames() -> None:
    alert = {
        "title": "DNS and process alert",
        "description": "Resolved Evil-Example.COM from powershell.exe and explorer.exe.",
    }
    iocs = extract_iocs(alert)
    domains = [ioc.normalized_value for ioc in iocs if ioc.type == "domain"]

    assert "evil-example.com" in domains
    assert "powershell.exe" not in domains
    assert "explorer.exe" not in domains


def test_extract_url_normalized() -> None:
    alert = {
        "title": "URL alert",
        "description": "Fetched HTTPS://Example-Test.ORG:443/path?a=1#frag.",
    }
    iocs = extract_iocs(alert)
    urls = [ioc for ioc in iocs if ioc.type == "url"]

    assert len(urls) == 1
    assert urls[0].normalized_value == "https://example-test.org/path?a=1"
    assert urls[0].validation_status == "valid_external"


def test_extract_hashes_without_overlap() -> None:
    sha256 = "a" * 64
    sha1 = "b" * 40
    md5 = "c" * 32
    alert = {
        "title": "Hashes",
        "description": f"sha256={sha256.upper()} sha1={sha1} md5={md5}",
    }
    iocs = extract_iocs(alert)
    types_by_val = {ioc.normalized_value: ioc.type for ioc in iocs}

    assert types_by_val[sha256] == "sha256"
    assert types_by_val[sha1] == "sha1"
    assert types_by_val[md5] == "md5"
    assert len([i for i in iocs if i.type in {"md5", "sha1", "sha256"}]) == 3


def test_deduplication_and_nested_raw_event() -> None:
    alert = {
        "source_ip": "8.8.4.4",
        "title": "Dup 8.8.4.4",
        "description": "Nested lookup",
        "raw_event": {
            "network": {
                "peers": ["8.8.4.4", "9.9.9.9"],
                "domain": "cdn.example-net.org",
            }
        },
    }
    iocs = extract_iocs(alert)
    values = [ioc.normalized_value for ioc in iocs]

    assert values.count("8.8.4.4") == 1
    assert "9.9.9.9" in values
    assert "cdn.example-net.org" in values


def test_validate_invalid_indicators() -> None:
    assert validate_ioc_value("999.999.999.999", "ipv4").validation_status == "invalid"
    assert validate_ioc_value("not_a_hash", "sha256").validation_status == "invalid"
    assert validate_ioc_value("zzzz" * 8, "md5").validation_status == "invalid"
    assert validate_ioc_value("bad domain!!", "domain").validation_status == "invalid"
    assert validate_ioc_value("ftp://example.org", "url").validation_status == "invalid"
