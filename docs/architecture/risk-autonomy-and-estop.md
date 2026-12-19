# A-Rei — Risk Classification, Autonomy Policy & Emergency Stop

> **Document Status:** **CONFIRMED BY OWNER (18 December 2026)** — Covers Decisions **D-03, D-04, and D-05**  
> **Last Updated:** 18 December 2026  
> **Covers:** Action Risk Classification Matrix (D-03), Autonomy Policy Matrix & Defaults (D-04), Emergency Stop Architecture (D-05)

---

## 1. Decision 3 (D-03) — Action Risk Classification Matrix (**CONFIRMED**)

*Confirmed by Owner (Abhishek) on 18 December 2026.*

### Core Classification Principles
1. **Impact, Scope & Context Over Tool Name:** Risk depends on actual impact, blast radius, reversibility, and uncertainty—never merely the tool or application invoked.
2. **Fail-Upward on Uncertainty:** Whenever target sensitivity, ownership, or reversibility cannot be verified deterministically, A-Rei must escalate to the next higher risk tier rather than rounding down.
3. **Immutable Risk Floor:** Agents and plugins can **never** downgrade their own action risk, and owner autonomy settings cannot bypass R3/R4 controls.

| Same Tool | Context A (Lower Risk) | Context B (Higher Risk) |
| :--- | :--- | :--- |
| **File Write** | Creating `notes.md` inside an approved project workspace (**R2**) | Writing to `C:\Windows\`, `.ssh\`, `.env`, or overwriting system configs (**R4**) |
| **Browser** | Reading documentation or searching public pages (**R1**) | Submitting a form, posting publicly, or clicking Checkout/Payment (**R3 / R4**) |
| **Shell / CLI** | Running `git status` or read-only diagnostics (**R1**) | Running `rm -rf`, modifying registry/firewall, or `net user` (**R4**) |

### Risk Tiers (R1–R4)

| Tier | Label | Representative Examples | Context Escalation Triggers | Proposed Default Control |
| :--- | :--- | :--- | :--- | :--- |
| **R1** | **Low Risk** | Read-only and harmless routine actions (answering questions, reading authorized files, read-only local/web search, opening permitted apps, reading calendar/tasks) | Reading sensitive credential stores or private unapproved directories escalates to **R3/R4** | Routine execution within granted permissions (**Tier 1** session) |
| **R2** | **Moderate Risk** | Reversible modifications within explicitly authorized workspaces (creating/editing project files, organizing approved folders, modifying project code, non-security preferences) | Overwriting untracked critical files, bulk operations (>threshold), ambiguity/uncertainty, or tainted external input escalates to **R3** | Draft/Stage at Level 2; **Tier 2** approval at Level 3; bounded execution at Level 4; mandatory logging + rollback snapshot |
| **R3** | **High Risk** | External communications, installations, and significant modifications (sending emails/messages, publishing content, installing software/plugins, deleting important files, changing OS/app settings, sharing private data externally) | Any involvement of security settings, identity, tokens/credentials, or irreversible external broadcast requires **Tier 3 Step-Up** | **Tier 2 Trusted UI Confirmation** mandatory (escalates to **Tier 3 Fresh Step-Up** for security/identity/credentials) |
| **R4** | **Critical Risk** | Financial transactions, security changes, credential changes, and irreversible high-impact actions (modifying auth/recovery/policies, granting admin/UAC privileges, disabling protections, permanently wiping critical data) | *Always Critical — cannot be downgraded by agents, plugins, preferences, or autonomy level* | **Tier 3 Fresh Step-Up Authentication + Explicit Approval** for every single action. **Never bypassed by Level 4.** |

---

## 2. Decision 4 (D-04) — Autonomy Policy Matrix & Defaults (**CONFIRMED**)

*Confirmed by Owner (Abhishek) on 18 December 2026.*

A-Rei enforces a 5-level graduated autonomy model. **Even at Level 4, R3 and R4 restrictions remain strictly enforced.**

| Autonomy Level | Mode | R1 (Low Risk) | R2 (Moderate Risk) | R3 (High Risk) | R4 (Critical Risk) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Level 0** | **Observe** | Allowed (read permitted context & report) | **Blocked** (observe only) | **Blocked** | **Blocked** |
| **Level 1** | **Suggest** | Allowed | **Suggest only** (propose text/plan; no execution) | **Suggest only** | **Suggest only** |
| **Level 2** | **Prepare** | Allowed | **Prepare / Draft only** (stage diffs or drafts without applying) | **Prepare / Draft only** (e.g., compose email draft; cannot send) | **Plan only** (cannot stage sensitive credential/system mutations) |
| **Level 3** | **Approved Execution** | Allowed (Tier 1) | **Tier 2 UI Confirmation** per action/plan | **Tier 2 UI Confirmation** (or **Tier 3** if security/identity/creds) | **Tier 3 Fresh Step-Up + Explicit Approval** |
| **Level 4** | **Bounded Autonomy** | Allowed (Tier 1) | **Allowed for pre-authorized routine categories** within strict scope, quota & rollback limits | **Still requires Tier 2/3 Explicit Approval** (never auto-executed) | **Still requires Tier 3 Fresh Step-Up + Explicit Approval** (hard ceiling) |

### Confirmed Autonomy Defaults & Isolation Rules
* **Level 2 Launch Default:** All newly enabled capabilities and workspaces start at **Level 2 (Prepare)** by default—drafting and staging work without executing side effects.
* **Explicit Level 3 Promotion:** Promoting a workspace or capability to **Level 3 (Approved Execution)** requires explicit owner authorization. Within Level 3, coherent R2 edits in a single plan may be presented for a single **Tier 2 Trusted UI Confirmation** showing the full diff/target list.
* **Strictly Opt-In Bounded Level 4:** Level 4 is never global; it is strictly opt-in per individual bounded workflow with mandatory per-run quotas (allowed targets, max actions, max file mutations, pre-action snapshot/rollback).
* **Zero Cross-Entity Permission Transfer:** Permissions never automatically transfer between plugins, agents, or workspaces.
* **Context Escalation & Taint Rule:** Reading sensitive files (`.env`, SSH keys, browser cookies, credential stores) escalates from R1 → **R3/R4**. Any workflow holding untrusted external input (`tainted_external`) blocks Level 4 auto-execution and requires **Tier 2/3 confirmation**.

---

## 3. Decision 5 (D-05) — Emergency Stop Architecture (**CONFIRMED**)

*Confirmed by Owner (Abhishek) on 18 December 2026.*

The Emergency Stop (**E-Stop**) is an owner-owned circuit breaker operating **below** the AI layer. It must function even if a local LLM hangs, an agent loops, or a plugin becomes unresponsive.

### 3.1 Activation Channels (Windows & Android)
* **Windows Global Hotkey:** Primary **`Ctrl + Alt + F12`**, Fallback **`Ctrl + Alt + F11`**, fully owner-configurable. A-Rei must perform **startup hotkey conflict detection** (notifying the owner immediately if Intel Graphics or another app claims the primary chord and activating the fallback/configured chord).
* **Windows Visible Controls:** Always-accessible system-tray E-Stop control and high-visibility header button in the desktop UI.
* **Android Equivalent Control:** Persistent quick-stop notification/tile + in-app E-Stop button (halts local Android actions immediately and dispatches an authenticated high-priority halt signal to Windows Core when connected).
* **Direct IPC Interrupt:** E-Stop triggers an out-of-band control signal directly to A-Rei Core (`areid`), bypassing all LLM queues and task schedulers.

### 3.2 Safe 6-Stage Halt Sequence (Preventing Corruption)

Abrupt `SIGKILL`/`TerminateProcess` during disk writes or database updates risks corrupting user files or SQLite state. A-Rei uses a **bounded graceful-then-force sequence**:

```text
[Owner Triggers E-Stop]
        │
        ▼ (T = 0 ms)
1. ATOMIC GATE FREEZE
   • PEP sets system_state = EMERGENCY_HALTED
   • All new autonomous requests rejected immediately
   • Pending outbound network/message/email buffers locked (nothing leaves device)
        │
        ▼ (T < 50 ms)
2. QUEUE PURGE & AGENT PAUSE
   • Task Orchestrator cancels all queued/unstarted steps
   • Agent Manager & Plugin Manager freeze scheduling
        │
        ▼ (T < 50 ms – 3,000 ms grace window)
3. COOPERATIVE SAFE CANCELLATION
   • Active tasks receive CANCEL_SAFE signal
   • File writers finish/abort atomic temp-file swaps (never half-write target files)
   • SQLite transactions roll back cleanly
   • Browser/Playwright workers stop navigating and release handles
        │
        ▼ (At Grace Timeout, e.g. 3s)
4. HARD OS CONTAINMENT (for hung/non-cooperative workers)
   • Windows Job Objects / subprocess trees for plugins & automation suspended/terminated
   • Active local LLM inference stream aborted to free 16 GB RAM immediately
   • Mid-commit non-interruptible OS calls flagged as "Needs Inspection"
        │
        ▼
5. LOG FLUSH & SNAPSHOT PRESERVATION
   • Flush hash-chained audit log + preserve rollback snapshots
   • Drop system autonomy temporarily to Level 0 (Observe)
        │
        ▼
6. POST-HALT RECONCILIATION REPORT & RESUME LOCK
   • Present categorized report to Owner
   • Autonomous execution remains LOCKED until explicit Owner authorization
```

### 3.3 Post-Halt Accountability Report
A-Rei must honestly report the exact outcome of every affected operation across four buckets:
1. **Cancelled Before Start** (zero side effects).
2. **Safely Stopped / Rolled Back** (interrupted cleanly or reverted via snapshot).
3. **Completed Before Halt** (finished before the interrupt reached commit boundary).
4. **Could Not Be Safely Interrupted / Needs Review** (e.g., external HTTP request already in flight or external app state changed—paired with explicit recovery guidance).

### 3.4 Resume Protocol (**CONFIRMED**)
Autonomy remains locked at **Level 0** after an Emergency Stop until the owner reviews the Post-Halt Reconciliation Report and satisfies the tier-matched authorization rule:
1. **Normal Halt:** Requires **Tier 2 Trusted UI Confirmation** to resume.
2. **Halt During an R3/R4 Operation:** Requires **Tier 3 Fresh Step-Up Authentication** to resume.
3. **Security Anomaly or Suspected Compromise:** Requires **Tier 3 Fresh Step-Up Authentication** followed by **mandatory security/integrity checks** (audit-chain verification, active session/device audit, plugin/file integrity check) before autonomous execution may resume.
