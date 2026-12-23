"""Deterministic evidence correlation service for SentinelX (Phase 5)."""

from typing import Any, Literal

from pydantic import BaseModel, Field

EvidenceCategory = Literal["fact", "hypothesis", "context", "unavailable"]
EvidenceStance = Literal["supporting", "conflicting", "neutral"]


class CorrelatedEvidence(BaseModel):
    """Deduplicated, traceable evidence item produced by correlating agent outputs."""

    evidence_id: str = Field(..., min_length=1, description="Deterministic evidence identifier.")
    evidence_type: str = Field(..., min_length=1, description="Machine-readable evidence type.")
    description: str = Field(..., min_length=1, description="Concise factual summary.")
    source_agent: str = Field(..., min_length=1, description="Agent or service that produced this item.")
    evidence_category: EvidenceCategory = Field(
        ...,
        description="Whether this item is an observed fact, hypothesis, context, or unavailable info.",
    )
    stance: EvidenceStance = Field(
        ...,
        description="Whether the item supports risk, conflicts with risk, or is neutral.",
    )
    confidence: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Evidence support confidence (0.0-1.0) when supplied by the source.",
    )
    related_ioc: str | None = Field(
        default=None,
        description="Related normalized IOC value, if applicable.",
    )
    source_reference: str = Field(
        ...,
        min_length=1,
        description="Traceable pointer back to the originating agent output or field.",
    )


def _add_if_unique(
    items: list[CorrelatedEvidence],
    seen: set[tuple[str, str, str]],
    *,
    evidence_type: str,
    description: str,
    source_agent: str,
    evidence_category: EvidenceCategory,
    stance: EvidenceStance,
    confidence: float | None,
    related_ioc: str | None,
    source_reference: str,
) -> None:
    key = (evidence_type, (related_ioc or "").lower(), description.strip().lower())
    if key in seen:
        return
    seen.add(key)
    evidence_id = f"EV-{len(items) + 1:03d}"
    items.append(
        CorrelatedEvidence(
            evidence_id=evidence_id,
            evidence_type=evidence_type,
            description=description,
            source_agent=source_agent,
            evidence_category=evidence_category,
            stance=stance,
            confidence=confidence,
            related_ioc=related_ioc,
            source_reference=source_reference,
        )
    )


def correlate_evidence(
    *,
    triage_result: dict[str, Any] | None = None,
    investigation_result: dict[str, Any] | None = None,
    extracted_iocs: list[dict[str, Any]] | None = None,
    enrichment_results: dict[str, Any] | None = None,
) -> list[CorrelatedEvidence]:
    """Aggregate, deduplicate, and classify evidence across completed analysis stages.

    Preserves traceability back to original findings and never fabricates evidence
    or treats missing/unavailable intelligence as proof of maliciousness or safety.
    """
    items: list[CorrelatedEvidence] = []
    seen: set[tuple[str, str, str]] = set()

    assessed_severity = (
        str(triage_result.get("assessed_severity", "")).lower()
        if isinstance(triage_result, dict)
        else ""
    )
    high_or_critical_triage = assessed_severity in {"high", "critical"}

    # 1. Triage observations
    if isinstance(triage_result, dict):
        triage_conf = triage_result.get("confidence")
        conf_val = float(triage_conf) if isinstance(triage_conf, (int, float)) else None
        category = str(triage_result.get("category", "unknown"))
        _add_if_unique(
            items,
            seen,
            evidence_type="triage_classification",
            description=(
                f"Alert classified as '{category}' with assessed severity "
                f"'{assessed_severity or 'unknown'}' (original: "
                f"'{triage_result.get('original_severity', 'unknown')}')."
            ),
            source_agent="triage_agent",
            evidence_category="fact",
            stance="supporting" if high_or_critical_triage else "neutral",
            confidence=conf_val,
            related_ioc=None,
            source_reference="triage_result.category",
        )

    # 2. Investigation findings (facts vs hypotheses, supporting vs conflicting)
    if isinstance(investigation_result, dict):
        findings = investigation_result.get("findings") or []
        for idx, finding in enumerate(findings):
            if not isinstance(finding, dict):
                continue
            ftype = str(finding.get("finding_type", "unknown_finding"))
            desc = str(finding.get("description", "")).strip() or ftype
            raw_conf = finding.get("confidence")
            conf_val = float(raw_conf) if isinstance(raw_conf, (int, float)) else None

            if ftype == "benign_admin_activity":
                stance: EvidenceStance = "conflicting" if high_or_critical_triage else "neutral"
                ev_cat: EvidenceCategory = "fact"
            elif ftype == "insufficient_evidence":
                stance = "neutral"
                ev_cat = "unavailable"
            elif ftype == "outbound_data_transfer" and "exceeding" not in desc.lower() and "threshold" not in desc.lower():
                stance = "neutral"
                ev_cat = "fact"
            else:
                stance = "supporting"
                ev_cat = "fact"

            _add_if_unique(
                items,
                seen,
                evidence_type=f"finding:{ftype}",
                description=desc,
                source_agent="investigation_agent",
                evidence_category=ev_cat,
                stance=stance,
                confidence=conf_val,
                related_ioc=None,
                source_reference=f"investigation_result.findings[{idx}]",
            )

    # 3. Validated IOC extraction results (private/invalid are NEVER supporting risk)
    for idx, ioc in enumerate(extracted_iocs or []):
        if not isinstance(ioc, dict):
            continue
        norm_val = str(ioc.get("normalized_value", "")).strip()
        ioc_type = str(ioc.get("type", "unknown"))
        val_status = str(ioc.get("validation_status", "invalid"))
        if not norm_val:
            continue

        if val_status == "valid_external":
            desc = f"Extracted externally queryable {ioc_type} indicator '{norm_val}'."
            ev_cat = "context"
        elif val_status == "valid_private_or_reserved":
            desc = f"Extracted private/reserved {ioc_type} indicator '{norm_val}' (excluded from external lookup)."
            ev_cat = "context"
        else:
            desc = f"Malformed {ioc_type} indicator '{norm_val}' rejected."
            ev_cat = "unavailable"

        _add_if_unique(
            items,
            seen,
            evidence_type=f"ioc:{ioc_type}",
            description=desc,
            source_agent="ioc_extraction",
            evidence_category=ev_cat,
            stance="neutral",
            confidence=1.0 if val_status != "invalid" else 0.0,
            related_ioc=norm_val,
            source_reference=f"extracted_iocs[{idx}]",
        )

    # 4. Threat intelligence observations (unavailable/skipped != clean verdict)
    if isinstance(enrichment_results, dict):
        for idx, res in enumerate(enrichment_results.get("results") or []):
            if not isinstance(res, dict):
                continue
            indicator = str(res.get("indicator", "")).strip()
            provider = str(res.get("provider", "unknown"))
            lookup_status = str(res.get("lookup_status", "skipped"))
            mal = res.get("malicious_detections")
            susp = res.get("suspicious_detections")
            harm = res.get("harmless_detections")

            if lookup_status == "success":
                mal_n = int(mal) if isinstance(mal, int) else 0
                susp_n = int(susp) if isinstance(susp, int) else 0
                harm_n = int(harm) if isinstance(harm, int) else 0

                if mal_n > 0 or susp_n > 0:
                    stance = "supporting"
                    desc = (
                        f"{provider} reported {mal_n} malicious and {susp_n} suspicious "
                        f"detection(s) for '{indicator}' (contextual observation)."
                    )
                    conf_val = 0.85 if mal_n >= 3 else 0.7
                elif harm_n > 0:
                    stance = "conflicting" if high_or_critical_triage else "neutral"
                    desc = (
                        f"{provider} reported 0 malicious, 0 suspicious, and {harm_n} harmless "
                        f"detection(s) for '{indicator}'."
                    )
                    conf_val = 0.75
                else:
                    stance = "neutral"
                    desc = f"{provider} returned a report for '{indicator}' with no conclusive detections."
                    conf_val = 0.4

                _add_if_unique(
                    items,
                    seen,
                    evidence_type="threat_intel_observation",
                    description=desc,
                    source_agent="threat_intelligence_enrichment",
                    evidence_category="fact",
                    stance=stance,
                    confidence=conf_val,
                    related_ioc=indicator or None,
                    source_reference=f"enrichment_results.results[{idx}]",
                )
            else:
                reason = res.get("error") or f"lookup_status={lookup_status}"
                _add_if_unique(
                    items,
                    seen,
                    evidence_type="threat_intel_unavailable",
                    description=(
                        f"{provider} enrichment unavailable/skipped for '{indicator}' "
                        f"({lookup_status}: {reason}). Not treated as clean."
                    ),
                    source_agent="threat_intelligence_enrichment",
                    evidence_category="unavailable",
                    stance="neutral",
                    confidence=None,
                    related_ioc=indicator or None,
                    source_reference=f"enrichment_results.results[{idx}]",
                )

    return items
