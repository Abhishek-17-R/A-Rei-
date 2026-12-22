import { FormEvent, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AuditEventRow,
  ChatTurn,
  EstopStatus,
  HealthPayload,
  HostRuntimeInfo,
  PendingApproval,
} from "./types";

type ActiveTab = "chat" | "providers" | "audit" | "recovery";

export function App() {
  const [tab, setTab] = useState<ActiveTab>("chat");
  const [hostInfo, setHostInfo] = useState<HostRuntimeInfo | null>(null);
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [estopStatus, setEstopStatus] = useState<EstopStatus | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState<PendingApproval[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Privacy & Routing controls (defaults: LOCAL_ONLY + 3B Q4_K_M)
  const [route, setRoute] = useState<string>("auto");
  const [localModelId, setLocalModelId] = useState<string>("qwen2.5-3b-q4_k_m");
  const [privacyMode, setPrivacyMode] = useState<"LOCAL_ONLY" | "CLOUD_ALLOWED_REDACTED">(
    "LOCAL_ONLY",
  );
  const [incognito, setIncognito] = useState<boolean>(false);

  // Chat state
  const [messages, setMessages] = useState<ChatTurn[]>([]);
  const [promptInput, setPromptInput] = useState<string>("");
  const [sending, setSending] = useState<boolean>(false);

  // Onboarding Ceremony (never persisted in WebView storage)
  const [oneTimeMrk, setOneTimeMrk] = useState<string | null>(null);
  const [reenteredMrk, setReenteredMrk] = useState<string>("");
  const [offlineAck, setOfflineAck] = useState<boolean>(false);
  const [onboardingBusy, setOnboardingBusy] = useState<boolean>(false);

  // Provider vault form (transient only; cleared immediately on dispatch)
  const [providerStatus, setProviderStatus] = useState<{
    gemini_configured: boolean;
    openai_compatible_configured: boolean;
  }>({ gemini_configured: false, openai_compatible_configured: false });
  const [selectedProvider, setSelectedProvider] = useState<"gemini" | "openai_compatible">("gemini");
  const [providerKeyInput, setProviderKeyInput] = useState<string>("");
  const [pendingKeySave, setPendingKeySave] = useState<{
    providerId: string;
    challengeId: string;
    apiKey: string;
  } | null>(null);

  // Audit & Recovery tab state
  const [auditEvents, setAuditEvents] = useState<AuditEventRow[]>([]);
  const [auditCheckMsg, setAuditCheckMsg] = useState<string | null>(null);
  const [usageSummary, setUsageSummary] = useState<Record<string, Record<string, number>>>({});
  const [recoveryInput, setRecoveryInput] = useState<string>("");
  const [recoveryMsg, setRecoveryMsg] = useState<string | null>(null);

  const refreshState = async () => {
    try {
      const [hInfo, hPayload] = await Promise.all([
        invoke<HostRuntimeInfo>("host_runtime_info"),
        invoke<HealthPayload>("core_health"),
      ]);
      setHostInfo(hInfo);
      setHealth(hPayload);
      setEstopStatus(hPayload.estop);
      if (hPayload.onboarding_complete) {
        const [prov, pend, usage] = await Promise.all([
          invoke<{ gemini_configured: boolean; openai_compatible_configured: boolean }>(
            "provider_status",
          ),
          invoke<{ pending: PendingApproval[] }>("list_pending_approvals"),
          invoke<Record<string, Record<string, number>>>("get_usage"),
        ]);
        setProviderStatus(prov);
        setPendingApprovals(pend.pending);
        setUsageSummary(usage);
      }
      setErrorBanner(null);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  useEffect(() => {
    void refreshState();
    const timer = window.setInterval(() => {
      void refreshState();
    }, 5000);

    const unlistenReq = listen("arei://estop-requested", () => {
      setEstopStatus((prev) => ({
        estop_phase: "CANCELLATION_REQUESTED",
        system_state: "EMERGENCY_HALTED",
        confirmed_stopped: false,
        cancellation_requested: true,
        reconciliation: prev?.reconciliation ?? null,
      }));
    });
    const unlistenUpd = listen<EstopStatus>("arei://estop-updated", (ev) => {
      setEstopStatus(ev.payload);
      void refreshState();
    });

    return () => {
      window.clearInterval(timer);
      void unlistenReq.then((fn) => fn());
      void unlistenUpd.then((fn) => fn());
    };
  }, []);

  const handleBeginOnboarding = async () => {
    setOnboardingBusy(true);
    setErrorBanner(null);
    try {
      const res = await invoke<{ recovery_key_one_time: string }>("onboarding_begin");
      setOneTimeMrk(res.recovery_key_one_time);
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setOnboardingBusy(false);
    }
  };

  const handleCompleteOnboarding = async (e: FormEvent) => {
    e.preventDefault();
    setOnboardingBusy(true);
    setErrorBanner(null);
    try {
      await invoke("onboarding_complete", {
        reenteredRecoveryKey: reenteredMrk,
        offlineAcknowledged: offlineAck,
      });
      setOneTimeMrk(null);
      setReenteredMrk("");
      setOfflineAck(false);
      await refreshState();
    } catch (err) {
      setErrorBanner(String(err));
    } finally {
      setOnboardingBusy(false);
    }
  };

  const handleSendChat = async (e: FormEvent) => {
    e.preventDefault();
    const text = promptInput.trim();
    if (!text || sending) return;
    const userTurn: ChatTurn = { id: `u_${Date.now()}`, role: "user", content: text };
    const nextHistory = [...messages, userTurn];
    setMessages(nextHistory);
    setPromptInput("");
    setSending(true);
    try {
      const resp = await invoke<{
        task_id: string;
        phase: string;
        phase_history: string[];
        error_code: string | null;
        error_detail: string | null;
        challenge_id: string | null;
        result?: {
          provider_id: string;
          model_name: string;
          text: string;
          latency_ms: number;
          usage: { total_tokens: number };
          fallback_note?: string | null;
          warnings: string[];
        };
      }>("send_chat", {
        messages: nextHistory
          .filter((m) => m.role === "user" || m.role === "assistant")
          .map((m) => ({ role: m.role, content: m.content })),
        route,
        localModelId,
        privacyMode,
        incognito,
        confirmationId: null,
        stepUpVerified: false,
      });

      if (resp.result) {
        setMessages((prev) => [
          ...prev,
          {
            id: `a_${Date.now()}`,
            role: "assistant",
            content: resp.result!.text,
            meta: {
              provider: resp.result!.provider_id,
              model: resp.result!.model_name,
              latency_ms: resp.result!.latency_ms,
              tokens: resp.result!.usage.total_tokens,
              fallback_note: resp.result!.fallback_note,
              warnings: resp.result!.warnings,
              phases: resp.phase_history,
            },
          },
        ]);
      } else {
        setMessages((prev) => [
          ...prev,
          {
            id: `s_${Date.now()}`,
            role: "system",
            content: `${resp.error_code ?? resp.phase}: ${resp.error_detail ?? "Action blocked or awaiting approval."}`,
            meta: { error_code: resp.error_code, phases: resp.phase_history },
          },
        ]);
      }
      await refreshState();
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { id: `e_${Date.now()}`, role: "system", content: `IPC / Runtime error: ${String(err)}` },
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleSaveProviderKey = async (e: FormEvent) => {
    e.preventDefault();
    const keyVal = providerKeyInput.trim();
    if (!keyVal) return;
    setErrorBanner(null);
    try {
      await invoke("set_provider_key", {
        providerId: selectedProvider,
        apiKey: keyVal,
        confirmationId: null,
        stepUpVerified: false,
      });
      setProviderKeyInput("");
      await refreshState();
    } catch (err) {
      const msg = String(err);
      // Extract R4 Tier 3 challenge if Core emitted AuthorizationRequiredError
      const match = msg.match(/"challenge_id":"([^"]+)"/);
      if (match) {
        setPendingKeySave({
          providerId: selectedProvider,
          challengeId: match[1],
          apiKey: keyVal,
        });
        setProviderKeyInput("");
        await refreshState();
      } else {
        setErrorBanner(msg);
      }
    }
  };

  const handleApproveModal = async (ch: PendingApproval, approve: boolean) => {
    setErrorBanner(null);
    try {
      let stepUpVerified = false;
      if (approve && ch.required_auth_tier === "TIER_3") {
        const res = await invoke<{ verified: boolean; outcome: string }>("trigger_step_up", {
          reason: `Authorize ${ch.risk_tier} ${ch.action_type} on ${ch.target_summary}`,
        });
        if (!res.verified) {
          setErrorBanner(`Step-up authentication did not verify (${res.outcome}).`);
          return;
        }
        stepUpVerified = true;
      }

      await invoke("decide_approval", {
        challengeId: ch.challenge_id,
        approve,
        stepUpVerified,
      });

      if (approve && pendingKeySave && pendingKeySave.challengeId === ch.challenge_id) {
        await invoke("set_provider_key", {
          providerId: pendingKeySave.providerId,
          apiKey: pendingKeySave.apiKey,
          confirmationId: ch.challenge_id,
          stepUpVerified,
        });
        setPendingKeySave(null);
      }
      await refreshState();
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleTriggerEstop = async () => {
    setEstopStatus((prev) => ({
      estop_phase: "CANCELLATION_REQUESTED",
      system_state: "EMERGENCY_HALTED",
      confirmed_stopped: false,
      cancellation_requested: true,
      reconciliation: prev?.reconciliation ?? null,
    }));
    try {
      const updated = await invoke<EstopStatus>("trigger_estop", {
        reason: "Owner Header Emergency Stop",
        duringR3R4: pendingApprovals.length > 0,
      });
      setEstopStatus(updated);
      await refreshState();
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const handleResumeEstop = async () => {
    if (!estopStatus) return;
    setErrorBanner(null);
    try {
      const needsTier3 =
        estopStatus.reconciliation?.during_r3_r4 || estopStatus.reconciliation?.anomaly_detected;
      let stepUpVerified = false;
      if (needsTier3) {
        const res = await invoke<{ verified: boolean; outcome: string }>("trigger_step_up", {
          reason: "Authorize A-Rei resume after R3/R4 Emergency Stop",
        });
        if (!res.verified) {
          setErrorBanner(`Tier 3 resume step-up failed (${res.outcome}).`);
          return;
        }
        stepUpVerified = true;
      }
      const next = await invoke<EstopStatus>("resume_estop", {
        ownerConfirmedUi: true,
        stepUpVerified,
      });
      setEstopStatus(next);
      await refreshState();
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const loadAudit = async () => {
    try {
      const res = await invoke<{ events: AuditEventRow[] }>("get_audit_recent", { limit: 30 });
      setAuditEvents(res.events);
    } catch (err) {
      setErrorBanner(String(err));
    }
  };

  const topApproval = useMemo(() => pendingApprovals[0] ?? null, [pendingApprovals]);
  const needsOnboarding = health !== null && !health.onboarding_complete;
  const halted =
    estopStatus?.estop_phase === "CANCELLATION_REQUESTED" ||
    estopStatus?.estop_phase === "CONFIRMED_STOPPED" ||
    health?.system_state === "EMERGENCY_HALTED";

  return (
    <div className="app-shell">
      {/* HEADER */}
      <header className="topbar">
        <div className="brand">
          <div>
            <div className="brand-title">A-REI</div>
            <div className="brand-sub">Built from zero. Built to rule.</div>
          </div>
        </div>

        <div className="status-pills">
          <span className={`pill ${halted ? "danger" : "ok"}`}>
            {halted
              ? `E-STOP: ${estopStatus?.estop_phase ?? "EMERGENCY_HALTED"}`
              : `PEP: ${health?.system_state ?? "CONNECTING"}`}
          </span>

          {health && (
            <span
              className={`pill ${
                health.ram.available_gib >= health.ram["3b_required_gib"] ? "ok" : "warn"
              }`}
              title={`3B requires ${health.ram["3b_required_gib"]} GiB; 1.5B requires ${health.ram["1_5b_required_gib"]} GiB`}
            >
              RAM Free: {health.ram.available_gib.toFixed(2)} / {health.ram.total_gib.toFixed(1)} GiB (
              {health.ram.used_pct.toFixed(0)}%)
            </span>
          )}

          {health && (
            <span className={`pill ${health.hello.owner_enrolled ? "ok" : "warn"}`}>
              Hello: {health.hello.owner_enrolled ? "Enrolled" : "OS Fallback"}
            </span>
          )}

          {hostInfo && (
            <span className="pill ok" title={hostInfo.desktop_exe_path}>
              Pipe Allowlist: Active ({hostInfo.active_hotkey})
            </span>
          )}

          <button className="estop-btn" onClick={() => void handleTriggerEstop()}>
            EMERGENCY STOP
          </button>
        </div>
      </header>

      {/* BANNERS */}
      <div>
        {hostInfo?.hotkey_conflict_banner && (
          <div className="banner warn">Hotkey Notice: {hostInfo.hotkey_conflict_banner}</div>
        )}
        {errorBanner && <div className="banner danger">{errorBanner}</div>}
      </div>

      {/* BODY WORKSPACE */}
      <div className="workspace">
        <aside className="sidebar">
          <nav className="nav-tabs">
            <button className={`nav-btn ${tab === "chat" ? "active" : ""}`} onClick={() => setTab("chat")}>
              Chat &amp; Gateway
            </button>
            <button
              className={`nav-btn ${tab === "providers" ? "active" : ""}`}
              onClick={() => setTab("providers")}
            >
              Providers &amp; Usage
            </button>
            <button
              className={`nav-btn ${tab === "audit" ? "active" : ""}`}
              onClick={() => {
                setTab("audit");
                void loadAudit();
              }}
            >
              Audit Chain &amp; Host
            </button>
            <button
              className={`nav-btn ${tab === "recovery" ? "active" : ""}`}
              onClick={() => setTab("recovery")}
            >
              Owner Recovery
            </button>
          </nav>

          <div className="card">
            <h3>Privacy &amp; Routing</h3>
            <label style={{ display: "block", marginBottom: 6 }}>
              Route:
              <select
                style={{ width: "100%", marginTop: 4 }}
                value={route}
                onChange={(e) => setRoute(e.target.value)}
              >
                <option value="auto">Auto (Local first + safe fallback)</option>
                <option value="local">Local Only (llama-server)</option>
                <option value="gemini">Google Gemini API</option>
                <option value="openai_compatible">OpenAI-Compatible API</option>
              </select>
            </label>
            <label style={{ display: "block", marginBottom: 6 }}>
              Local Baseline:
              <select
                style={{ width: "100%", marginTop: 4 }}
                value={localModelId}
                onChange={(e) => setLocalModelId(e.target.value)}
              >
                <option value="qwen2.5-3b-q4_k_m">Qwen 2.5 3B Q4_K_M (~5.28 GiB)</option>
                <option value="qwen2.5-1.5b-q4_k_m">Qwen 2.5 1.5B Q4_K_M (~3.64 GiB)</option>
              </select>
            </label>
            <label style={{ display: "block", marginBottom: 8 }}>
              Privacy Policy:
              <select
                style={{ width: "100%", marginTop: 4 }}
                value={privacyMode}
                onChange={(e) =>
                  setPrivacyMode(e.target.value as "LOCAL_ONLY" | "CLOUD_ALLOWED_REDACTED")
                }
              >
                <option value="LOCAL_ONLY">LOCAL_ONLY (0 outbound)</option>
                <option value="CLOUD_ALLOWED_REDACTED">CLOUD_ALLOWED_REDACTED</option>
              </select>
            </label>
            <label className="row-gap">
              <input
                type="checkbox"
                checked={incognito}
                onChange={(e) => setIncognito(e.target.checked)}
              />
              <span>Incognito Session Lock</span>
            </label>
          </div>

          <div className="card">
            <h3>Local Model Worker</h3>
            <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 8 }}>
              State: <strong>{health?.local_model.state ?? "UNLOADED"}</strong>
              <br />
              Model: {health?.local_model.active_model_id ?? "none"}
              <br />
              RSS: {health?.local_model.rss_gib?.toFixed(2) ?? "0.00"} GiB
            </div>
            <button
              className="btn"
              onClick={() => void invoke("unload_local_model").then(() => refreshState())}
            >
              Unload Local Model
            </button>
          </div>
        </aside>

        <main className="main-pane">
          {tab === "chat" && (
            <>
              <div className="chat-feed">
                {messages.length === 0 && (
                  <div className="card">
                    <h3>Authenticated Core Spine Ready</h3>
                    <p style={{ margin: 0, color: "var(--muted)" }}>
                      Owner-SID Named Pipe IPC, Central PEP, SQLCipher Audit Chain, and RAM Governor active.
                      {privacyMode === "LOCAL_ONLY" &&
                        " LOCAL_ONLY is enforced: cloud API calls are hard-blocked."}
                    </p>
                  </div>
                )}
                {messages.map((m) => (
                  <div key={m.id} className={`msg ${m.role}`}>
                    <div>{m.content}</div>
                    {m.meta && (
                      <div className="msg-meta">
                        {m.meta.provider && `${m.meta.provider} · ${m.meta.model}`}
                        {m.meta.latency_ms !== undefined && ` · ${m.meta.latency_ms} ms`}
                        {m.meta.tokens !== undefined && ` · ${m.meta.tokens} tokens`}
                        {m.meta.fallback_note && ` | Note: ${m.meta.fallback_note}`}
                        {m.meta.warnings && m.meta.warnings.length > 0 && ` | ${m.meta.warnings.join(" ")}`}
                      </div>
                    )}
                  </div>
                ))}
              </div>
              <form className="composer" onSubmit={(e) => void handleSendChat(e)}>
                <input
                  className="input"
                  placeholder={halted ? "System halted by E-Stop..." : "Message A-Rei..."}
                  value={promptInput}
                  disabled={halted || sending}
                  onChange={(e) => setPromptInput(e.target.value)}
                />
                <button className="btn primary" type="submit" disabled={halted || sending}>
                  {sending ? "Running..." : "Send"}
                </button>
              </form>
            </>
          )}

          {tab === "providers" && (
            <div style={{ display: "grid", gap: 14, maxWidth: 640 }}>
              <div className="card">
                <h3>Cloud Provider Vault Onboarding (R4 Tier 3 Gated)</h3>
                <p style={{ color: "var(--muted)", marginTop: 0 }}>
                  API keys travel directly from the Rust Named Pipe client into DPAPI Windows Credential
                  Manager. Zero keys are saved in WebView2 storage.
                </p>
                <div className="row-gap" style={{ marginBottom: 10 }}>
                  <span className={`pill ${providerStatus.gemini_configured ? "ok" : "warn"}`}>
                    Gemini: {providerStatus.gemini_configured ? "Configured" : "Not Set"}
                  </span>
                  <span className={`pill ${providerStatus.openai_compatible_configured ? "ok" : "warn"}`}>
                    OpenAI-Compat: {providerStatus.openai_compatible_configured ? "Configured" : "Not Set"}
                  </span>
                </div>
                <form onSubmit={(e) => void handleSaveProviderKey(e)} className="row-gap">
                  <select
                    value={selectedProvider}
                    onChange={(e) =>
                      setSelectedProvider(e.target.value as "gemini" | "openai_compatible")
                    }
                  >
                    <option value="gemini">Google Gemini API</option>
                    <option value="openai_compatible">OpenAI-Compatible</option>
                  </select>
                  <input
                    className="input"
                    type="password"
                    style={{ flex: 1 }}
                    placeholder="Paste developer API key..."
                    value={providerKeyInput}
                    onChange={(e) => setProviderKeyInput(e.target.value)}
                  />
                  <button className="btn primary" type="submit">
                    Store in Vault
                  </button>
                </form>
              </div>

              <div className="card">
                <h3>Session Usage &amp; Estimated Cost</h3>
                <pre className="mono-box">{JSON.stringify(usageSummary, null, 2)}</pre>
              </div>
            </div>
          )}

          {tab === "audit" && (
            <div style={{ display: "grid", gap: 12 }}>
              <div className="card row-gap">
                <button
                  className="btn primary"
                  onClick={() =>
                    void invoke<{ valid: boolean; verified_events: number }>("verify_audit")
                      .then((r) => setAuditCheckMsg(`Verified ${r.verified_events} chained entries cleanly.`))
                      .catch((e) => setAuditCheckMsg(`INTEGRITY ERROR: ${String(e)}`))
                  }
                >
                  Verify SQLCipher Audit Chain
                </button>
                <button className="btn" onClick={() => void loadAudit()}>
                  Refresh Events
                </button>
                {auditCheckMsg && <span>{auditCheckMsg}</span>}
              </div>

              {hostInfo && (
                <div className="card">
                  <h3>Host Security Verification</h3>
                  <div className="mono-box">
                    Pipe: {hostInfo.pipe_name}
                    {"\n"}Allowed Executable: {hostInfo.desktop_exe_path}
                    {"\n"}Bootstrap Secret in WebView: {String(hostInfo.bootstrap_secret_in_webview)}
                  </div>
                </div>
              )}

              <div className="card">
                <h3>Recent Hash-Chained Audit Events</h3>
                <table className="audit-table">
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>Action</th>
                      <th>Risk</th>
                      <th>Auth</th>
                      <th>Decision</th>
                      <th>Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditEvents.map((ev) => (
                      <tr key={ev.event_id}>
                        <td>{ev.seq}</td>
                        <td>{ev.action_type}</td>
                        <td>{ev.risk_tier}</td>
                        <td>{ev.auth_tier_used}</td>
                        <td>{ev.policy_decision}</td>
                        <td>{ev.target_summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "recovery" && (
            <div className="card" style={{ maxWidth: 620 }}>
              <h3>Execute Offline Master Recovery (Tier 3 + Session Revocation)</h3>
              <p style={{ color: "var(--muted)" }}>
                Re-asserts root ownership using your offline AREI-MRK1 key, re-wraps ORK under DPAPI,
                revokes all active sessions, and logs OWNER_RECOVERY_EXECUTED.
              </p>
              <div className="row-gap">
                <input
                  className="input"
                  style={{ flex: 1 }}
                  placeholder="AREI-MRK1-..."
                  value={recoveryInput}
                  onChange={(e) => setRecoveryInput(e.target.value)}
                />
                <button
                  className="btn danger"
                  onClick={() =>
                    void invoke<{ status: string; revoked_sessions: number }>("recovery_execute", {
                      recoveryKey: recoveryInput,
                    })
                      .then((r) => {
                        setRecoveryMsg(`Recovery succeeded; revoked ${r.revoked_sessions} sessions.`);
                        setRecoveryInput("");
                        return refreshState();
                      })
                      .catch((e) => setRecoveryMsg(String(e)))
                  }
                >
                  Execute Recovery
                </button>
              </div>
              {recoveryMsg && <p>{recoveryMsg}</p>}
            </div>
          )}
        </main>
      </div>

      {/* FIRST-RUN OFFLINE RECOVERY KEY ONBOARDING CEREMONY MODAL */}
      {needsOnboarding && (
        <div className="modal-backdrop">
          <div className="modal">
            <h2>Offline Master Recovery Key Onboarding Ceremony (D-02)</h2>
            <p style={{ color: "var(--muted)" }}>
              A-Rei creates your 256-bit Master Recovery Key locally using OS CSPRNG. It is displayed{" "}
              <strong>once</strong>, never saved to disk or cloud, and wraps your Owner Root Key.
            </p>
            {!oneTimeMrk ? (
              <button
                className="btn primary"
                disabled={onboardingBusy}
                onClick={() => void handleBeginOnboarding()}
              >
                {onboardingBusy ? "Generating..." : "Generate One-Time Recovery Key"}
              </button>
            ) : (
              <form onSubmit={(e) => void handleCompleteOnboarding(e)} style={{ display: "grid", gap: 10 }}>
                <div className="mono-box">{oneTimeMrk}</div>
                <label className="row-gap">
                  <input
                    type="checkbox"
                    checked={offlineAck}
                    onChange={(e) => setOfflineAck(e.target.checked)}
                  />
                  <span>
                    I have stored this key offline and understand A-Rei never saves or uploads it.
                  </span>
                </label>
                <input
                  className="input"
                  placeholder="Re-enter recovery key to verify dry-run ORK unwrap..."
                  value={reenteredMrk}
                  onChange={(e) => setReenteredMrk(e.target.value)}
                />
                <button
                  className="btn primary"
                  type="submit"
                  disabled={onboardingBusy || !offlineAck || !reenteredMrk.trim()}
                >
                  Verify &amp; Complete Onboarding
                </button>
              </form>
            )}
          </div>
        </div>
      )}

      {/* ISOLATED TIER 2 / TIER 3 ACTION CONFIRMATION MODAL */}
      {topApproval && (
        <div className="modal-backdrop">
          <div className="modal">
            <h2>
              Trusted Owner Confirmation ({topApproval.risk_tier} · {topApproval.required_auth_tier})
            </h2>
            <div className="mono-box" style={{ marginBottom: 12 }}>
              Actor: {topApproval.actor_id}
              {"\n"}Action: {topApproval.action_type}
              {"\n"}Target: {topApproval.target_summary}
              {"\n"}Consequences: {topApproval.consequences}
            </div>
            <div className="row-gap">
              <button className="btn primary" onClick={() => void handleApproveModal(topApproval, true)}>
                {topApproval.required_auth_tier === "TIER_3"
                  ? "Verify Windows Hello / OS Step-Up & Approve"
                  : "Approve Action"}
              </button>
              <button className="btn danger" onClick={() => void handleApproveModal(topApproval, false)}>
                Deny Action
              </button>
            </div>
          </div>
        </div>
      )}

      {/* EMERGENCY STOP HALT & 4-BUCKET RECONCILIATION MODAL */}
      {halted && estopStatus && (
        <div className="modal-backdrop">
          <div className="modal">
            <h2>EMERGENCY STOP — {estopStatus.estop_phase}</h2>
            <p style={{ color: "var(--muted)" }}>
              Autonomy is locked at <strong>Level 0 (Observe)</strong>.
              {estopStatus.estop_phase === "CANCELLATION_REQUESTED"
                ? " Logical PEP gate frozen; cancelling active workers..."
                : " All workers confirmed stopped and reconciled."}
            </p>
            {estopStatus.reconciliation && (
              <div className="mono-box" style={{ marginBottom: 12 }}>
                Cancelled Before Start: {estopStatus.reconciliation.cancelled_before_start.length}
                {"\n"}Safely Stopped / Rolled Back:{" "}
                {estopStatus.reconciliation.safely_stopped_or_rolled_back.length}
                {"\n"}Completed Before Halt: {estopStatus.reconciliation.completed_before_halt.length}
                {"\n"}Needs Review (External In-Flight): {estopStatus.reconciliation.needs_review.length}
              </div>
            )}
            <button
              className="btn primary"
              disabled={estopStatus.estop_phase !== "CONFIRMED_STOPPED"}
              onClick={() => void handleResumeEstop()}
            >
              {estopStatus.reconciliation?.during_r3_r4
                ? "Verify Tier 3 Step-Up & Resume"
                : "Confirm Review & Resume (Tier 2)"}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
