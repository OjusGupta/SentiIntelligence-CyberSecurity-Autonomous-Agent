/** Exact TypeScript mirrors of SentinelX FastAPI Pydantic schemas. */

export type SeverityLevel = "low" | "medium" | "high" | "critical";
export type AnalysisStatus = "completed" | "failed";
export type WorkflowStatus = "completed" | "completed_with_errors" | "failed";
export type AgentExecutionStatus = "pending" | "running" | "completed" | "failed" | "skipped";
export type RouteTarget =
  | "triage"
  | "investigation"
  | "ioc_extraction"
  | "threat_intelligence"
  | "evidence_correlation"
  | "risk_assessment"
  | "response_planning"
  | "finalize";

export type AlertCategory =
  | "authentication"
  | "network"
  | "endpoint"
  | "data_access"
  | "suspicious_activity"
  | "unknown";

export type IOCType = "ipv4" | "ipv6" | "domain" | "url" | "md5" | "sha1" | "sha256";
export type IOCValidationStatus = "valid_external" | "valid_private_or_reserved" | "invalid";
export type LookupStatus = "success" | "no_report" | "skipped" | "provider_unavailable" | "failed";

export type EvidenceCategory = "fact" | "hypothesis" | "context" | "unavailable";
export type EvidenceStance = "supporting" | "conflicting" | "neutral";
export type RiskClassification = "low" | "medium" | "high" | "critical";
export type ConfidenceLevel = "low" | "medium" | "high";
export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";
export type OperationalImpact = "none" | "low" | "medium" | "high";

export type RecommendationCategory =
  | "monitor"
  | "investigate"
  | "credential_review"
  | "log_review"
  | "endpoint_inspection"
  | "network_investigation"
  | "threat_hunting"
  | "escalation"
  | "containment_recommendation";

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

export interface AlertRequest {
  alert_id: string;
  source: string;
  timestamp: string;
  severity: SeverityLevel;
  title: string;
  description: string;
  source_ip?: string | null;
  destination_ip?: string | null;
  hostname?: string | null;
  raw_event?: Record<string, unknown> | null;
}

export interface NormalizedAlert {
  alert_id: string;
  source: string;
  timestamp: string;
  severity: SeverityLevel;
  title: string;
  description: string;
  source_ip: string | null;
  destination_ip: string | null;
  hostname: string | null;
  raw_event: Record<string, unknown> | null;
}

export interface SecurityFinding {
  finding_type: string;
  description: string;
  evidence: Array<Record<string, unknown> | string>;
  confidence: number;
  reasoning: string;
}

export interface TriageResult {
  category: AlertCategory;
  original_severity: SeverityLevel;
  assessed_severity: SeverityLevel;
  confidence: number;
  reasons: string[];
  suspicious_indicators: string[];
  missing_information: string[];
  explanation: string;
}

export interface InvestigationResult {
  summary: string;
  findings: SecurityFinding[];
  evidence_items: Array<Record<string, unknown>>;
  insufficient_evidence: boolean;
  missing_information: string[];
}

export interface IOC {
  value: string;
  type: IOCType;
  normalized_value: string;
  source_field: string;
  validation_status: IOCValidationStatus;
}

export interface IOCEnrichment {
  indicator: string;
  indicator_type: IOCType;
  provider: string;
  lookup_status: LookupStatus;
  malicious_detections: number | null;
  suspicious_detections: number | null;
  harmless_detections: number | null;
  undetected: number | null;
  reputation: number | null;
  country: string | null;
  asn: number | string | null;
  last_analysis_date: string | null;
  report_url: string | null;
  retrieved_at: string;
  raw_summary: string | null;
  error: string | null;
}

export interface ThreatIntelligenceSummary {
  enabled: boolean;
  provider: string;
  status: string;
  total_iocs_considered: number;
  enriched_count: number;
  skipped_count: number;
  failed_count: number;
  results: IOCEnrichment[];
  errors: string[];
  note: string;
}

export interface CorrelatedEvidence {
  evidence_id: string;
  evidence_type: string;
  description: string;
  source_agent: string;
  evidence_category: EvidenceCategory;
  stance: EvidenceStance;
  confidence: number | null;
  related_ioc: string | null;
  source_reference: string;
}

export interface ScoreFactor {
  factor: string;
  points: number;
  reason: string;
  evidence_ref: string | null;
}

export interface RiskAssessment {
  score: number;
  classification: RiskClassification;
  confidence: number;
  confidence_level: ConfidenceLevel;
  confidence_explanation: string;
  contributing_factors: ScoreFactor[];
  mitigating_factors: ScoreFactor[];
  evidence_references: string[];
  explanation: string;
  assessment_version: string;
}

export interface ResponseRecommendation {
  recommendation_id: string;
  title: string;
  description: string;
  priority: SeverityLevel;
  rationale: string;
  supporting_evidence_refs: string[];
  category: RecommendationCategory;
  requires_human_approval: boolean;
  operational_impact: OperationalImpact;
  execution_status: "not_executed";
}

export interface ApprovalRecord {
  approval_id: string;
  recommendation_id: string;
  action_title: string;
  status: ApprovalStatus;
  required_role: string;
  reason: string;
  decided_by: string | null;
  decided_at: string | null;
  created_at: string;
}

export interface SupervisorDecision {
  step: number;
  next_node: RouteTarget;
  reason: string;
  timestamp: string;
}

export interface AgentExecutionRecord {
  agent_name: string;
  status: AgentExecutionStatus;
  started_at: string | null;
  ended_at: string | null;
  duration_ms: number | null;
  routing_reason: string | null;
  summary: string | null;
  error: string | null;
  attempt: number;
}

export interface AnalysisResponse {
  alert_id: string;
  status: AnalysisStatus;
  workflow_status: WorkflowStatus;
  normalized_alert: NormalizedAlert;
  triage: TriageResult;
  investigation: InvestigationResult;
  findings: SecurityFinding[];
  extracted_iocs: IOC[];
  threat_intelligence: ThreatIntelligenceSummary;
  correlated_evidence: CorrelatedEvidence[];
  risk_assessment: RiskAssessment | null;
  risk_assessment_status: string;
  response_recommendations: ResponseRecommendation[];
  approval_records: ApprovalRecord[];
  execution_trace: AgentExecutionRecord[];
  supervisor_decisions: SupervisorDecision[];
  completed_agents: string[];
  skipped_agents: string[];
  failed_agents: string[];
  agent_summaries: Record<string, string>;
  message: string;
}
