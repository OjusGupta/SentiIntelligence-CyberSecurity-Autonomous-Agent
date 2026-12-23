"""Deterministic, rule-based Alert Triage Agent (no LLM calls)."""

from typing import Any

from app.schemas.alert import NormalizedAlert, SeverityLevel
from app.schemas.incident import AlertCategory, TriageResult

_SEVERITY_ORDER: dict[SeverityLevel, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}

# Explicit keyword rules evaluated in priority order.
_CATEGORY_RULES: tuple[tuple[AlertCategory, tuple[str, ...]], ...] = (
    (
        "authentication",
        (
            "authentication_failure",
            "auth_failure",
            "failed_login",
            "login_failure",
            "login_success",
            "successful_login",
            "login_after_failure",
            "brute force",
            "bruteforce",
            "credential",
            "password",
            "mfa",
            "sso",
            "kerberos",
            "ntlm",
            "login",
            "logon",
            "account_lockout",
        ),
    ),
    (
        "data_access",
        (
            "data_access",
            "data_transfer",
            "outbound_transfer",
            "exfiltration",
            "file_access",
            "bulk_download",
            "database_query",
            "share_access",
            "data_export",
            "upload",
        ),
    ),
    (
        "endpoint",
        (
            "process_start",
            "process_creation",
            "powershell",
            "lsass",
            "registry",
            "scheduled_task",
            "service_install",
            "command_line",
            "endpoint",
            "edr",
            "malware",
            "binary",
            "execution",
        ),
    ),
    (
        "network",
        (
            "network",
            "firewall",
            "dns",
            "port_scan",
            "connection",
            "beacon",
            "proxy",
            "ids",
            "ips",
            "vpn",
            "traffic",
            "tls",
            "tcp",
            "udp",
        ),
    ),
    (
        "suspicious_activity",
        (
            "suspicious",
            "anomaly",
            "anomalous",
            "unusual",
            "unauthorized",
        ),
    ),
)

_HIGH_AUTH_FAILURE_THRESHOLD = 10
_MEDIUM_AUTH_FAILURE_THRESHOLD = 5
_LARGE_TRANSFER_BYTES_THRESHOLD = 1_000_000_000  # 1 GB (decimal)


def _to_alert_dict(alert: dict[str, Any] | NormalizedAlert) -> dict[str, Any]:
    if isinstance(alert, NormalizedAlert):
        return alert.model_dump(mode="python")
    return dict(alert)


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def _is_explicitly_authorized(raw_event: dict[str, Any]) -> bool:
    return bool(
        raw_event.get("is_authorized_admin") is True
        or raw_event.get("authorized") is True
        or raw_event.get("maintenance_window") is True
    )


def _classify_alert(
    text: str,
    event_type: str,
    raw_event: dict[str, Any],
) -> tuple[AlertCategory, str, float]:
    """Classify alert using explicit, deterministic keyword and field rules."""
    combined = f"{event_type} {text}".lower()

    # Check explicit structured event fields first.
    if "failed_attempts" in raw_event or raw_event.get("successful_login_after_failures") is True:
        return (
            "authentication",
            "Matched authentication rule via structured login fields in raw_event.",
            0.9,
        )

    if "bytes_transferred" in raw_event or "transfer_bytes" in raw_event:
        return (
            "data_access",
            "Matched data_access rule via transfer volume field in raw_event.",
            0.85,
        )

    for category, keywords in _CATEGORY_RULES:
        for keyword in keywords:
            if keyword in combined:
                base_confidence = 0.85 if keyword in event_type.lower() else 0.75
                return (
                    category,
                    f"Matched '{category}' rule on keyword '{keyword}'.",
                    base_confidence,
                )

    return (
        "unknown",
        "No explicit classification rule matched the supplied alert fields.",
        0.3,
    )


def _max_severity(a: SeverityLevel, b: SeverityLevel) -> SeverityLevel:
    return a if _SEVERITY_ORDER[a] >= _SEVERITY_ORDER[b] else b


def _assess_severity(
    original_severity: SeverityLevel,
    category: AlertCategory,
    raw_event: dict[str, Any],
) -> tuple[SeverityLevel, list[str]]:
    """Assess severity using documented rules while preserving original severity."""
    assessed: SeverityLevel = original_severity
    reasons: list[str] = []

    if _is_explicitly_authorized(raw_event):
        assessed = "low"
        reasons.append(
            "Explicit authorized/administrative context is present in raw_event; "
            f"assessed severity set to 'low' (original severity: '{original_severity}')."
        )
        return assessed, reasons

    if category == "authentication":
        failed_attempts = _safe_int(raw_event.get("failed_attempts"))
        success_after_fail = raw_event.get("successful_login_after_failures") is True or (
            failed_attempts is not None
            and failed_attempts >= 1
            and raw_event.get("login_succeeded") is True
        )
        if success_after_fail:
            assessed = _max_severity(assessed, "high")
            reasons.append(
                "Successful login explicitly reported after failed attempts; "
                "minimum assessed severity is 'high'."
            )
        elif failed_attempts is not None and failed_attempts >= _HIGH_AUTH_FAILURE_THRESHOLD:
            assessed = _max_severity(assessed, "high")
            reasons.append(
                f"Observed failed_attempts={failed_attempts} meets threshold "
                f"(>= {_HIGH_AUTH_FAILURE_THRESHOLD}); minimum assessed severity is 'high'."
            )
        elif failed_attempts is not None and failed_attempts >= _MEDIUM_AUTH_FAILURE_THRESHOLD:
            assessed = _max_severity(assessed, "medium")
            reasons.append(
                f"Observed failed_attempts={failed_attempts} meets threshold "
                f"(>= {_MEDIUM_AUTH_FAILURE_THRESHOLD}); minimum assessed severity is 'medium'."
            )
        else:
            reasons.append(
                "No severity escalation rule triggered for authentication alert; "
                f"retained original severity '{original_severity}'."
            )

    elif category == "data_access":
        bytes_val = _safe_int(raw_event.get("bytes_transferred"))
        if bytes_val is None:
            bytes_val = _safe_int(raw_event.get("transfer_bytes"))
        if bytes_val is not None and bytes_val >= _LARGE_TRANSFER_BYTES_THRESHOLD:
            assessed = _max_severity(assessed, "high")
            reasons.append(
                f"Observed transfer volume ({bytes_val} bytes) meets threshold "
                f"(>= {_LARGE_TRANSFER_BYTES_THRESHOLD} bytes); minimum assessed severity is 'high'."
            )
        else:
            reasons.append(
                "No transfer-volume escalation rule triggered; "
                f"retained original severity '{original_severity}'."
            )

    else:
        reasons.append(
            f"Retained original severity '{original_severity}' under deterministic Phase 2 triage rules."
        )

    return assessed, reasons


def _extract_suspicious_indicators(
    alert: dict[str, Any],
    raw_event: dict[str, Any],
) -> list[str]:
    """Extract only observable indicators actually present in the alert."""
    indicators: list[str] = []

    failed_attempts = _safe_int(raw_event.get("failed_attempts"))
    if failed_attempts is not None and failed_attempts >= 2:
        indicators.append(f"failed_attempts={failed_attempts}")

    if raw_event.get("successful_login_after_failures") is True:
        indicators.append("successful_login_after_failures=true")
    elif (
        failed_attempts is not None
        and failed_attempts >= 1
        and raw_event.get("login_succeeded") is True
    ):
        indicators.append("login_succeeded_after_failures=true")

    bytes_val = _safe_int(raw_event.get("bytes_transferred"))
    if bytes_val is None:
        bytes_val = _safe_int(raw_event.get("transfer_bytes"))
    if bytes_val is not None:
        indicators.append(f"bytes_transferred={bytes_val}")

    if raw_event.get("command_line"):
        indicators.append(f"command_line_present={raw_event.get('process_name', 'unknown_process')}")
    elif raw_event.get("process_name"):
        indicators.append(f"process_name={raw_event['process_name']}")

    if raw_event.get("destination_port") is not None:
        indicators.append(f"destination_port={raw_event['destination_port']}")

    if raw_event.get("destination_domain"):
        indicators.append(f"destination_domain={raw_event['destination_domain']}")

    if alert.get("source_ip"):
        indicators.append(f"source_ip={alert['source_ip']}")
    if alert.get("destination_ip"):
        indicators.append(f"destination_ip={alert['destination_ip']}")

    return indicators


def _identify_missing_information(
    alert: dict[str, Any],
    raw_event: dict[str, Any],
    category: AlertCategory,
) -> list[str]:
    """List context missing from the supplied alert that would improve triage."""
    missing: list[str] = []

    if not raw_event:
        missing.append("Structured raw_event telemetry is missing.")

    if not alert.get("source_ip"):
        missing.append("Source IP address is not provided.")
    if not alert.get("hostname"):
        missing.append("Affected hostname is not provided.")

    if category == "authentication":
        if (
            "successful_login_after_failures" not in raw_event
            and "login_succeeded" not in raw_event
        ):
            missing.append("Whether a successful login followed the authentication failures.")
        missing.append("Source IP reputation context (not available in Phase 2).")
        missing.append("Historical login baseline for the targeted account or host.")
    elif category == "data_access":
        if not alert.get("destination_ip") and not raw_event.get("destination_domain"):
            missing.append("Transfer destination (IP or domain) is not provided.")
        if "baseline_bytes" not in raw_event:
            missing.append("Baseline transfer volume for this host or user.")
        if "authorized" not in raw_event and "is_authorized_admin" not in raw_event:
            missing.append("Confirmation of whether the transfer was authorized.")
    elif category == "endpoint":
        if "parent_process" not in raw_event:
            missing.append("Parent process lineage is not provided.")
        if "file_hash" not in raw_event:
            missing.append("Executable hash or code-signature status is not provided.")
        if "authorized" not in raw_event and "is_authorized_admin" not in raw_event:
            missing.append("Confirmation of whether the endpoint activity was authorized.")
    elif category == "network":
        if not alert.get("destination_ip"):
            missing.append("Destination IP address is not provided.")
        missing.append("Associated firewall or flow log context.")
        missing.append("Destination reputation context (not available in Phase 2).")
    elif category == "unknown":
        missing.append("Structured event_type to enable deterministic classification.")
        missing.append("Additional log context describing what triggered the alert.")

    return missing


def run_triage(alert: dict[str, Any] | NormalizedAlert) -> TriageResult:
    """Run deterministic triage rules on a normalized security alert.

    Preserves ``original_severity`` separately from ``assessed_severity`` and
    explicitly explains any difference. Does not assume malicious intent.
    """
    data = _to_alert_dict(alert)
    original_severity: SeverityLevel = data["severity"]
    title = str(data.get("title", ""))
    description = str(data.get("description", ""))
    raw_event_raw = data.get("raw_event")
    raw_event: dict[str, Any] = raw_event_raw if isinstance(raw_event_raw, dict) else {}
    event_type = str(raw_event.get("event_type", ""))

    category, class_reason, class_confidence = _classify_alert(
        text=f"{title} {description}",
        event_type=event_type,
        raw_event=raw_event,
    )
    assessed_severity, severity_reasons = _assess_severity(
        original_severity=original_severity,
        category=category,
        raw_event=raw_event,
    )
    indicators = _extract_suspicious_indicators(data, raw_event)
    missing = _identify_missing_information(data, raw_event, category)

    reasons = [class_reason, *severity_reasons]

    if original_severity != assessed_severity:
        diff_note = (
            f"Assessed severity '{assessed_severity}' differs from original severity "
            f"'{original_severity}' based on the supplied event data."
        )
    else:
        diff_note = (
            f"Assessed severity matches original severity '{original_severity}'."
        )

    explanation = (
        f"Alert classified as '{category}' based on deterministic rules. "
        f"{diff_note} This triage does not confirm malicious intent and requires "
        "further evidence review."
    )

    # Adjust confidence modestly when structured telemetry is absent.
    confidence = class_confidence if raw_event else max(0.2, round(class_confidence - 0.15, 2))

    return TriageResult(
        category=category,
        original_severity=original_severity,
        assessed_severity=assessed_severity,
        confidence=round(min(max(confidence, 0.0), 1.0), 2),
        reasons=reasons,
        suspicious_indicators=indicators,
        missing_information=missing,
        explanation=explanation,
    )
