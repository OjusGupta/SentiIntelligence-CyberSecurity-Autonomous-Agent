# SentinelX Agent Workflow

## Overview

SentinelX models incident analysis as a directed, stateful workflow using LangGraph. Each stage updates a shared typed state object so that findings, evidence, and decisions remain auditable and explainable from initial alert ingestion through final defensive recommendation.

## Planned Flow

```text
Incoming Alert
      │
      ▼
1. Ingestion & Triage
      │
      ▼
2. Suspicious Activity Investigation
      │
      ▼
3. Threat Indicator Enrichment
      │
      ▼
4. Event Correlation
      │
      ▼
5. Risk Assessment
      │
      ▼
6. Defensive Response Recommendations
      │
      ▼
Explainable Incident Report (Human Review)
```

Conditional edges may route low-risk or duplicate alerts directly to summary reporting, or loop back for additional investigation when high-severity indicators are discovered.

## Planned Agents & Responsibilities

### 1. Triage Agent
- **Purpose:** Validate, normalize, and classify incoming security alerts.
- **Inputs:** Raw alert payload conforming to the alert schema.
- **Outputs:** Normalized alert, initial severity estimate, extracted entities, and routing decision.

### 2. Investigation Agent
- **Purpose:** Analyze alert context and related log activity to determine what occurred.
- **Inputs:** Normalized alert and relevant sample/queried logs.
- **Outputs:** Structured observations, affected assets/accounts, and investigative hypotheses backed by evidence.

### 3. Threat Intelligence Enrichment Agent
- **Purpose:** Enrich indicators of compromise (IP addresses, domains, URLs, file hashes).
- **Inputs:** Extracted indicators from triage and investigation.
- **Outputs:** Indicator reputation context, known associations, and confidence levels using defensive intelligence sources.

### 4. Event Correlation Agent
- **Purpose:** Identify relationships between the current alert and other observed events.
- **Inputs:** Current findings, enriched indicators, and historical/related event records.
- **Outputs:** Linked events, reconstructed incident timeline, and potential campaign/pattern indicators.

### 5. Risk Assessment Agent
- **Purpose:** Compute an explainable risk level and impact summary for the incident.
- **Inputs:** Investigation evidence, enrichment context, correlated timeline, and asset criticality.
- **Outputs:** Risk score, severity tier, confidence rating, and clear rationale explaining key risk drivers.

### 6. Response Recommendation Agent
- **Purpose:** Produce actionable, defensive containment, eradication, and hardening recommendations.
- **Inputs:** Assessed incident record and supporting evidence.
- **Outputs:** Prioritized defensive playbook steps, rationale per step, and verification checks for human analyst review.

## Guardrails

- No agent executes destructive or automated remediation actions autonomously without human approval.
- All outputs must be structured via Pydantic schemas and grounded in observed evidence.
- Sensitive values and API credentials must never be included in prompts, tool outputs, or incident reports.
