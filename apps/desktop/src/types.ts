export interface HostRuntimeInfo {
  pipe_name: string;
  desktop_exe_path: string;
  allowed_exe_enforced: boolean;
  bootstrap_secret_in_webview: boolean;
  daemon_running: boolean;
  active_hotkey: string;
  hotkey_conflict_banner: string | null;
}

export interface EstopReconciliation {
  cancelled_before_start: Array<{ task_id: string; goal: string; status?: string }>;
  safely_stopped_or_rolled_back: Array<{ task_id: string; goal: string; route?: string }>;
  completed_before_halt: Array<{ task_id: string; goal: string; route?: string }>;
  needs_review: Array<{ task_id: string; goal: string; route?: string; guidance?: string }>;
  during_r3_r4: boolean;
  anomaly_detected: boolean;
  reason: string;
  gate_frozen_ms: number;
  cancellation_requested_at: number;
  confirmed_stopped_at: number | null;
}

export interface EstopStatus {
  estop_phase: "IDLE" | "CANCELLATION_REQUESTED" | "CONFIRMED_STOPPED";
  system_state: string;
  confirmed_stopped: boolean;
  cancellation_requested: boolean;
  reconciliation: EstopReconciliation | null;
}

export interface HealthPayload {
  status: string;
  startup_integrity_error: string | null;
  onboarding_complete: boolean;
  keys_initialized: boolean;
  system_state: string;
  estop: EstopStatus | null;
  ram: {
    total_gib: number;
    available_gib: number;
    used_pct: number;
    "3b_required_gib": number;
    "1_5b_required_gib": number;
  };
  local_model: {
    state: string;
    active_model_id: string | null;
    backend: string;
    pid: number | null;
    rss_gib: number;
  };
  hello: {
    api_available: boolean;
    owner_enrolled: boolean;
    readiness: string;
    fallback_available: boolean;
  };
  hotkeys: {
    primary: { chord: string; available: boolean; win32_error: number };
    fallback: { chord: string; available: boolean; win32_error: number };
  };
}

export interface PendingApproval {
  challenge_id: string;
  actor_id: string;
  action_type: string;
  target_summary: string;
  risk_tier: string;
  required_auth_tier: "TIER_2" | "TIER_3";
  consequences: string;
  expires_at: number;
}

export interface ChatTurn {
  id: string;
  role: "user" | "assistant" | "system";
  content: string;
  meta?: {
    provider?: string;
    model?: string;
    latency_ms?: number;
    tokens?: number;
    fallback_note?: string | null;
    warnings?: string[];
    error_code?: string | null;
    phases?: string[];
  };
}

export interface AuditEventRow {
  seq: number;
  event_id: string;
  timestamp_utc: string;
  actor_id: string;
  action_type: string;
  target_summary: string;
  risk_tier: string;
  auth_tier_used: string;
  policy_decision: string;
  outcome_status: string;
}
