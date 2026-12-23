"""Deterministic, evidence-based Log Investigation Agent (no LLM calls)."""

from typing import Any

from app.schemas.alert import NormalizedAlert
from app.schemas.incident import InvestigationResult, SecurityFinding, TriageResult

_OUTBOUND_REVIEW_THRESHOLD_BYTES = 100_000_000  # 100 MB (decimal)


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


def _extract_evidence_items(alert: dict[str, Any], raw_event: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect factual evidence directly present in the alert and raw_event."""
    items: list[dict[str, Any]] = []

    for field in ("alert_id", "source", "timestamp", "severity", "source_ip", "destination_ip", "hostname"):
        value = alert.get(field)
        if value is not None:
            items.append({"field": field, "value": str(value) if field == "timestamp" else value})

    for key, value in raw_event.items():
        if key.startswith("_"):
            continue
        if value is not None:
            items.append({"field": f"raw_event.{key}", "value": value})

    return items


def _check_benign_admin(raw_event: dict[str, Any]) -> SecurityFinding | None:
    """Identify explicitly supplied authorized administrative context."""
    is_admin = raw_event.get("is_authorized_admin") is True
    is_authorized = raw_event.get("authorized") is True
    is_maintenance = raw_event.get("maintenance_window") is True
    change_ticket = raw_event.get("change_ticket")

    if not (is_admin or is_authorized or is_maintenance or change_ticket):
        return None

    evidence: list[dict[str, Any] | str] = []
    for key in ("is_authorized_admin", "authorized", "maintenance_window", "change_ticket", "username", "action"):
        if key in raw_event and raw_event[key] is not None:
            evidence.append({key: raw_event[key]})

    return SecurityFinding(
        finding_type="benign_admin_activity",
        description="Supplied event includes explicit authorized administrative context.",
        evidence=evidence,
        confidence=0.85,
        reasoning=(
            "Observed fact: the supplied raw_event explicitly marks this activity as authorized "
            "or within an administrative/maintenance context. Hypothesis: this may represent "
            "legitimate administrative activity and should not automatically be treated as malicious "
            "unless independent evidence contradicts the ticket or authorization."
        ),
    )


def _check_repeated_auth_failures(raw_event: dict[str, Any]) -> SecurityFinding | None:
    """Report repeated authentication failures using the exact observed count."""
    failed_attempts = _safe_int(raw_event.get("failed_attempts"))
    if failed_attempts is None or failed_attempts < 2:
        return None

    evidence: list[dict[str, Any] | str] = [{"failed_attempts": failed_attempts}]
    for key in ("event_type", "username", "auth_method", "source_ip"):
        if key in raw_event and raw_event[key] is not None:
            evidence.append({key: raw_event[key]})

    confidence = 0.9 if failed_attempts >= 5 else 0.75
    return SecurityFinding(
        finding_type="repeated_authentication_failures",
        description=f"Observed {failed_attempts} failed authentication attempts in supplied event data.",
        evidence=evidence,
        confidence=confidence,
        reasoning=(
            f"Observed fact: raw_event reports exactly {failed_attempts} failed attempts. "
            "No additional login events were inferred. Hypothesis: repeated failures could "
            "indicate password guessing, a misconfigured client, or credential issues; "
            "additional login history is needed to distinguish these causes."
        ),
    )


def _check_successful_login_after_failures(raw_event: dict[str, Any]) -> SecurityFinding | None:
    """Detect successful login after failures ONLY when explicitly supported."""
    failed_attempts = _safe_int(raw_event.get("failed_attempts"))
    explicit_flag = raw_event.get("successful_login_after_failures") is True
    combined_flags = (
        failed_attempts is not None
        and failed_attempts >= 1
        and raw_event.get("login_succeeded") is True
    )

    if not (explicit_flag or combined_flags):
        return None

    evidence: list[dict[str, Any] | str] = []
    if explicit_flag:
        evidence.append({"successful_login_after_failures": True})
    if raw_event.get("login_succeeded") is True:
        evidence.append({"login_succeeded": True})
    if failed_attempts is not None:
        evidence.append({"failed_attempts": failed_attempts})
    for key in ("username", "event_type", "auth_method"):
        if key in raw_event and raw_event[key] is not None:
            evidence.append({key: raw_event[key]})

    return SecurityFinding(
        finding_type="successful_login_after_failures",
        description="Supplied event explicitly reports a successful login following failed attempts.",
        evidence=evidence,
        confidence=0.9,
        reasoning=(
            "Observed fact: raw_event explicitly indicates authentication succeeded after prior "
            "failures. Hypothesis: this pattern warrants investigation because it can indicate "
            "either an account compromise or a legitimate user recovering their credentials."
        ),
    )


def _check_outbound_data_transfer(
    alert: dict[str, Any],
    raw_event: dict[str, Any],
) -> SecurityFinding | None:
    """Inspect supplied outbound transfer details without assuming maliciousness."""
    bytes_val = _safe_int(raw_event.get("bytes_transferred"))
    if bytes_val is None:
        bytes_val = _safe_int(raw_event.get("transfer_bytes"))
    if bytes_val is None:
        return None

    baseline_bytes = _safe_int(raw_event.get("baseline_bytes"))
    evidence: list[dict[str, Any] | str] = [{"bytes_transferred": bytes_val}]
    if baseline_bytes is not None:
        evidence.append({"baseline_bytes": baseline_bytes})
    if alert.get("destination_ip"):
        evidence.append({"destination_ip": alert["destination_ip"]})
    if raw_event.get("destination_domain"):
        evidence.append({"destination_domain": raw_event["destination_domain"]})
    if raw_event.get("protocol"):
        evidence.append({"protocol": raw_event["protocol"]})

    exceeds_baseline = baseline_bytes is not None and bytes_val > baseline_bytes
    exceeds_threshold = bytes_val >= _OUTBOUND_REVIEW_THRESHOLD_BYTES

    if exceeds_baseline:
        ratio = round(bytes_val / baseline_bytes, 2) if baseline_bytes and baseline_bytes > 0 else None
        ratio_text = f" ({ratio}x baseline)" if ratio is not None else ""
        description = (
            f"Observed outbound transfer of {bytes_val} bytes exceeding supplied baseline "
            f"of {baseline_bytes} bytes{ratio_text}."
        )
        confidence = 0.85
        reasoning = (
            "Observed fact: supplied transfer volume exceeds the explicitly provided baseline. "
            "Hypothesis: this deviation warrants analyst review to verify whether the transfer "
            "is expected business activity or unauthorized data movement."
        )
    elif exceeds_threshold:
        description = (
            f"Observed outbound transfer of {bytes_val} bytes meeting review threshold "
            f"(>= {_OUTBOUND_REVIEW_THRESHOLD_BYTES} bytes)."
        )
        confidence = 0.7
        reasoning = (
            "Observed fact: transfer volume meets the deterministic volume review threshold. "
            "No baseline was exceeded or confirmed; analyst context is required before treating "
            "the transfer as suspicious."
        )
    else:
        description = f"Observed data transfer of {bytes_val} bytes in supplied event data."
        confidence = 0.6
        reasoning = (
            "Observed fact: a transfer volume was reported, but it does not exceed the supplied "
            "baseline or deterministic review threshold. No suspicious intent is inferred."
        )

    return SecurityFinding(
        finding_type="outbound_data_transfer",
        description=description,
        evidence=evidence,
        confidence=confidence,
        reasoning=reasoning,
    )


def _check_endpoint_activity(
    alert: dict[str, Any],
    raw_event: dict[str, Any],
) -> SecurityFinding | None:
    """Report observed endpoint/process telemetry without inventing details."""
    endpoint_keys = ("process_name", "parent_process", "command_line", "file_path")
    present_keys = [k for k in endpoint_keys if raw_event.get(k) is not None]
    if not present_keys:
        return None

    evidence: list[dict[str, Any] | str] = []
    if alert.get("hostname"):
        evidence.append({"hostname": alert["hostname"]})
    for key in present_keys:
        evidence.append({key: raw_event[key]})
    if raw_event.get("username"):
        evidence.append({"username": raw_event["username"]})

    process_label = raw_event.get("process_name") or "unspecified process"
    return SecurityFinding(
        finding_type="endpoint_activity",
        description=f"Observed endpoint activity involving '{process_label}' in supplied event data.",
        evidence=evidence,
        confidence=0.75 if raw_event.get("command_line") else 0.65,
        reasoning=(
            "Observed fact: process/endpoint attributes listed in evidence were directly supplied "
            "by the alert. Hypothesis: these attributes may merit human review depending on "
            "expected host behavior and authorization; this finding does not confirm malware or compromise."
        ),
    )


def run_investigation(
    alert: dict[str, Any] | NormalizedAlert,
    triage: TriageResult | None = None,
) -> InvestigationResult:
    """Examine a normalized alert and extract structured, evidence-backed findings.

    Produces an explicit ``insufficient_evidence`` finding instead of fabricating
    results when the supplied data lacks actionable telemetry.
    """
    data = _to_alert_dict(alert)
    raw_event_raw = data.get("raw_event")
    raw_event: dict[str, Any] = raw_event_raw if isinstance(raw_event_raw, dict) else {}

    evidence_items = _extract_evidence_items(data, raw_event)
    findings: list[SecurityFinding] = []
    missing_information: list[str] = list(triage.missing_information) if triage else []

    if not raw_event and "Structured raw_event telemetry is missing." not in missing_information:
        missing_information.append("Structured raw_event telemetry is missing.")

    # Evaluate deterministic investigation patterns.
    benign_finding = _check_benign_admin(raw_event)
    if benign_finding is not None:
        findings.append(benign_finding)

    auth_fail_finding = _check_repeated_auth_failures(raw_event)
    if auth_fail_finding is not None:
        findings.append(auth_fail_finding)

    success_after_fail = _check_successful_login_after_failures(raw_event)
    if success_after_fail is not None:
        findings.append(success_after_fail)

    transfer_finding = _check_outbound_data_transfer(data, raw_event)
    if transfer_finding is not None:
        findings.append(transfer_finding)

    endpoint_finding = _check_endpoint_activity(data, raw_event)
    if endpoint_finding is not None:
        findings.append(endpoint_finding)

    if not findings:
        if not missing_information:
            missing_information.append(
                "Additional structured raw_event fields and corroborating log records."
            )
        findings.append(
            SecurityFinding(
                finding_type="insufficient_evidence",
                description="Insufficient evidence in the supplied alert to confirm any specific pattern.",
                evidence=evidence_items[:5],
                confidence=0.3,
                reasoning=(
                    "Observed fact: the supplied alert did not contain enough structured evidence "
                    "to match any Phase 2 investigation pattern. No events, indicators, or intent "
                    "were inferred or fabricated."
                ),
            )
        )
        summary = (
            "Insufficient evidence to identify a specific security pattern from the supplied alert."
        )
        return InvestigationResult(
            summary=summary,
            findings=findings,
            evidence_items=evidence_items,
            insufficient_evidence=True,
            missing_information=missing_information,
        )

    finding_types = ", ".join(f.finding_type for f in findings)
    summary = (
        f"Identified {len(findings)} evidence-backed finding(s) from supplied alert data: "
        f"{finding_types}."
    )
    return InvestigationResult(
        summary=summary,
        findings=findings,
        evidence_items=evidence_items,
        insufficient_evidence=False,
        missing_information=missing_information,
    )
