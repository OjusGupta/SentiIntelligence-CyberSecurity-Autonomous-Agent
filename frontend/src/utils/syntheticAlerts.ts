import type { AlertRequest } from "@/types/sentinelx";

export interface SyntheticAlertPreset {
  id: string;
  label: string;
  file: string;
  payload: AlertRequest;
}

/**
 * Exact mirrors of the five synthetic JSON fixtures under data/test_alerts/.
 * These are sample inputs for manual testing only — never live incidents.
 */
export const SYNTHETIC_ALERT_PRESETS: SyntheticAlertPreset[] = [
  {
    id: "repeated_failed_login",
    label: "Repeated Failed Login (SYN-AUTH-001)",
    file: "data/test_alerts/repeated_failed_login.json",
    payload: {
      alert_id: "SYN-AUTH-001",
      source: "Synthetic SIEM",
      timestamp: "2026-12-24T01:10:00Z",
      severity: "high",
      title: "Multiple failed login attempts detected",
      description:
        "Synthetic test alert representing repeated failed authentication attempts against a fictional account.",
      source_ip: "192.0.2.45",
      destination_ip: "198.51.100.10",
      hostname: "sso-gateway-01.example.internal",
      raw_event: {
        _synthetic_notice: "SYNTHETIC TEST DATA - not a real security incident.",
        event_type: "authentication_failure",
        username: "jdoe_demo",
        failed_attempts: 8,
        auth_method: "password",
      },
    },
  },
  {
    id: "successful_login_after_failures",
    label: "Success After Failures (SYN-AUTH-002)",
    file: "data/test_alerts/successful_login_after_failures.json",
    payload: {
      alert_id: "SYN-AUTH-002",
      source: "Synthetic Identity Provider",
      timestamp: "2026-12-24T01:15:00Z",
      severity: "medium",
      title: "Successful login after multiple failures",
      description:
        "Synthetic test alert where a fictional user login succeeded immediately after prior failed attempts.",
      source_ip: "203.0.113.77",
      destination_ip: "198.51.100.10",
      hostname: "vpn-edge-01.example.internal",
      raw_event: {
        _synthetic_notice: "SYNTHETIC TEST DATA - not a real security incident.",
        event_type: "login_success",
        username: "mchen_demo",
        failed_attempts: 6,
        login_succeeded: true,
        successful_login_after_failures: true,
        auth_method: "password",
      },
    },
  },
  {
    id: "unusual_outbound_transfer",
    label: "Outbound Data Transfer (SYN-DATA-001)",
    file: "data/test_alerts/unusual_outbound_transfer.json",
    payload: {
      alert_id: "SYN-DATA-001",
      source: "Synthetic DLP Sensor",
      timestamp: "2026-12-24T01:20:00Z",
      severity: "medium",
      title: "Large outbound data transfer observed",
      description:
        "Synthetic test alert reporting outbound transfer volume above a fictional host baseline.",
      source_ip: "10.10.20.15",
      destination_ip: "198.51.100.200",
      hostname: "filesrv-02.example.internal",
      raw_event: {
        _synthetic_notice: "SYNTHETIC TEST DATA - not a real security incident.",
        event_type: "outbound_transfer",
        username: "svc_export_demo",
        bytes_transferred: 1500000000,
        baseline_bytes: 100000000,
        protocol: "https",
        destination_domain: "uploads.example.invalid",
      },
    },
  },
  {
    id: "suspicious_endpoint_activity",
    label: "Endpoint Process Execution (SYN-ENDP-001)",
    file: "data/test_alerts/suspicious_endpoint_activity.json",
    payload: {
      alert_id: "SYN-ENDP-001",
      source: "Synthetic EDR",
      timestamp: "2026-12-24T01:25:00Z",
      severity: "high",
      title: "Suspicious endpoint process execution",
      description:
        "Synthetic test alert with fictional process and command-line metadata for defensive review.",
      source_ip: "10.10.30.42",
      destination_ip: null,
      hostname: "wkst-demo-07.example.internal",
      raw_event: {
        _synthetic_notice: "SYNTHETIC TEST DATA - not a real security incident.",
        event_type: "process_start",
        username: "alex_demo",
        process_name: "powershell.exe",
        parent_process: "explorer.exe",
        command_line: "powershell.exe -NoProfile -Command Get-Date",
      },
    },
  },
  {
    id: "benign_admin_activity",
    label: "Authorized Admin Activity (SYN-ADMIN-001)",
    file: "data/test_alerts/benign_admin_activity.json",
    payload: {
      alert_id: "SYN-ADMIN-001",
      source: "Synthetic Audit Log",
      timestamp: "2026-12-24T01:30:00Z",
      severity: "medium",
      title: "Scheduled administrative maintenance task",
      description:
        "Synthetic test alert representing explicitly authorized maintenance performed by a fictional admin account.",
      source_ip: "10.10.0.5",
      destination_ip: "10.10.0.12",
      hostname: "admin-jump-01.example.internal",
      raw_event: {
        _synthetic_notice: "SYNTHETIC TEST DATA - not a real security incident.",
        event_type: "process_start",
        username: "admin_demo",
        is_authorized_admin: true,
        maintenance_window: true,
        change_ticket: "CHG-000123",
        action: "configuration_backup",
      },
    },
  },
];
