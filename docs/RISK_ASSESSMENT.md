# SentinelX Risk Assessment & Response Planning (Phase 5)

## Overview

Phase 5 converts the evidence collected by SentinelX's specialist agents into:

1. Deduplicated, traceable **correlated evidence**.
2. A deterministic, explainable **risk score (0–100)** and classification.
3. A **separate confidence assessment** measuring evidence quality and independence.
4. Prioritized, evidence-grounded **defensive recommendations** (never auto-executed).
5. Pending **human approval records** for consequential or disruptive actions.

## Evidence Correlation (`backend/app/services/evidence_correlator.py`)

Aggregates observations from:
- `triage_agent`
- `investigation_agent`
- `ioc_extraction`
- `threat_intelligence_enrichment`

Deduplicates repeated items by `(evidence_type, related_ioc, description)`. Distinguishes `fact`, `hypothesis`, `context`, and `unavailable` categories, and marks items `supporting`, `conflicting`, or `neutral`. Private/reserved/invalid IOCs and unavailable threat intelligence reports are never treated as malicious or clean verdicts.

## Deterministic Risk Scoring Formula (v1.0.0)

```text
score = clamp(0, 100,
    base_severity_points
  + finding_points        (deduplicated by finding_type, capped at +30)
  + threat_intel_points   (single strongest valid external report, capped at +25)
  - mitigating_points     (explicit benign/admin context or clean TI report)
)
```

### Base Severity Points
| Assessed Severity | Points |
|-------------------|--------|
| `low`             | 10     |
| `medium`          | 25     |
| `high`            | 40     |
| `critical`        | 55     |

### Finding Contributions (deduplicated, cap +30)
- `successful_login_after_failures`: `+20`
- `outbound_data_transfer` (above baseline/threshold): `+15`
- `repeated_authentication_failures`: `+12`
- `endpoint_activity`: `+12`
- `benign_admin_activity`: `-20` (mitigating)

### Threat Intelligence Contributions (single best valid external report, cap +25)
- `malicious_detections >= 5`: `+25`
- `malicious_detections >= 1`: `+15`
- `suspicious_detections >= 1` (0 malicious): `+8`
- `0 malicious, 0 suspicious, harmless > 0`: `-5` (mitigating)
- `no_report` / `skipped` / `unavailable` / `failed`: `0`

### Classification Thresholds (`RiskThresholds`)
| Classification | Score Range |
|----------------|-------------|
| `critical`     | 80–100      |
| `high`         | 60–79       |
| `medium`       | 30–59       |
| `low`          | 0–29        |

## Confidence Assessment (Separate from Risk)

Confidence measures evidence independence and consistency (not severity):
- Base: `0.25`
- Triage classification present: `+0.15`
- Actionable investigation finding present: `+0.20` (or `-0.10` if `insufficient_evidence`)
- Validated IOC telemetry present: `+0.15`
- Successful external threat intelligence report: `+0.20`
- Conflicting evidence detected: `-0.15`
- Clamped to `[0.10, 1.00]`: `high` (`>= 0.75`), `medium` (`>= 0.45`), `low` (`< 0.45`).

## Defensive Response Planning & Human Approval

`backend/app/agents/response_planner.py` generates category- and evidence-specific recommendations. All recommendations have `execution_status = "not_executed"`. Any consequential or disruptive action (credential reset/session revocation, egress restriction, endpoint isolation, indicator blocking) sets `requires_human_approval = True` and creates a matching `ApprovalRecord(status="pending")`.

SentinelX does **not** execute firewall changes, IP blocks, account disables, endpoint isolation, or shell commands in Phase 5.

## Known Limitations

- Deterministic rule-based scoring and recommendations (no LLM reasoning yet).
- Single-alert scope; cross-alert correlation and persistence are deferred to later phases.
- Approval records are generated per response; persistent approval workflow storage requires a database phase.
