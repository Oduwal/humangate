/* HumanGate Frontend — 100% self-contained, zero external requests */
const state = {
  policy: null,
  stats: null,
  callCode: null,
  seals: [],
  loadedSealRecord: null,
  latestMcpToken: "",
  piSandbox: true,
  piUsername: "",
  piSdkInitialized: false,
  piSdkAuthenticated: false,
  sessionToken: "",
  guestToken: "",
};

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 2800);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function money(n) {
  return `${Number(n || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} π`;
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  const sessionToken = sessionStorage.getItem("humangate_pi_token") || state.sessionToken;
  const guestToken = sessionStorage.getItem("humangate_guest_token") || state.guestToken;
  if (sessionToken) {
    headers["Authorization"] = `Bearer ${sessionToken}`;
  } else if (guestToken) {
    headers["X-Guest-Token"] = guestToken;
  }
  const res = await fetch(path, { credentials: "same-origin", ...options, headers });
  if (res.status === 401 && path !== "/api/auth/unlock" && path !== "/api/pi/session") {
    $("pin-overlay").classList.remove("hidden");
    throw new Error("Locked");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || "Request failed");
  return data;
}

function renderTopAndStats(stats, policy) {
  if (stats) {
    state.stats = stats;
    $("m-pending").textContent = stats.pending_approvals;
    $("m-saved").textContent = money(stats.money_saved);
    $("m-scrubbed").textContent = stats.secrets_scrubbed;
    $("m-seals").textContent = stats.human_seals_issued;
    const badge = $("nav-pending");
    badge.textContent = stats.pending_approvals;
    badge.classList.toggle("hidden", !stats.pending_approvals);
  }
  if (policy) {
    state.policy = policy;
    const spent = state.stats ? state.stats.spent_today : 0;
    $("cap-pill").textContent = `Spend Today: ${money(spent)} / ${money(policy.daily_spend_cap)}`;
    const ksBtn = $("kill-switch-btn");
    const statusPill = $("live-status-pill");
    const statusDot = $("live-status-dot");
    const statusText = $("live-status-text");
    if (policy.master_kill_switch) {
      ksBtn.textContent = "Master Kill Switch: ON (All Agents Frozen)";
      ksBtn.classList.add("armed");
      statusPill.classList.add("killed");
      statusDot.className = "dot-red";
      statusText.textContent = "KILL SWITCH ACTIVE · Agents Frozen";
    } else {
      ksBtn.textContent = "Master Kill Switch: OFF";
      ksBtn.classList.remove("armed");
      statusPill.classList.remove("killed");
      statusDot.className = "dot-green";
      statusText.textContent = "Firewall Active · Private Vault";
    }
    $("pol-daily-cap").value = policy.daily_spend_cap;
    $("pol-threshold").value = policy.approval_threshold;
    $("pol-scrub").checked = Boolean(policy.auto_scrub_secrets);
  }
}

function statusBadge(status) {
  if (status === "PENDING_HUMAN_APPROVAL") return `<span class="badge badge-amber">FROZEN · WAITING FOR YOU</span>`;
  if (status === "HUMAN_APPROVED") return `<span class="badge badge-green">HUMAN APPROVED + SEALED</span>`;
  if (status === "AUTO_ALLOWED") return `<span class="badge badge-green">AUTO ALLOWED</span>`;
  return `<span class="badge badge-red">${escapeHtml(status.replaceAll("_", " "))}</span>`;
}

function renderActions(actions) {
  const el = $("actions-list");
  if (!actions.length) {
    el.innerHTML = `<p class="muted">No agent activity yet. Click one of the 3 simulation buttons above to test the live firewall.</p>`;
    return;
  }
  el.innerHTML = actions
    .map((a) => {
      const pending = a.status === "PENDING_HUMAN_APPROVAL";
      return `
        <article class="action-card ${pending ? "pending" : ""}">
          <div class="action-top">
            <div>
              ${statusBadge(a.status)}
              <div class="action-title">${escapeHtml(a.agent_name)} — ${escapeHtml(a.description)}</div>
              <div class="muted">Target: <code>${escapeHtml(a.target)}</code> · ${escapeHtml(a.created_at)}</div>
            </div>
            <div class="action-amount">${money(a.amount)}</div>
          </div>
          <div class="muted">${escapeHtml(a.reason)}</div>
          ${
            pending
              ? `<div class="action-btns">
                   <button class="btn btn-approve btn-sm act-pi-pay" data-id="${a.id}" type="button">Approve &amp; Pay ${money(a.amount)} (Pi)</button>
                   <button class="btn btn-secondary btn-sm act-approve" data-id="${a.id}" type="button">Local Approve &amp; Seal</button>
                   <button class="btn btn-danger btn-sm act-block" data-id="${a.id}" type="button">Block &amp; Save ${money(a.amount)}</button>
                 </div>`
              : a.seal_id
              ? `<div><span class="badge badge-green">Proof-of-Human Seal #${a.seal_id} issued</span></div>`
              : ""
          }
        </article>`;
    })
    .join("");

  el.querySelectorAll(".act-pi-pay").forEach((btn) => {
    btn.addEventListener("click", () => startPiPayment({ product_code: "agent_spend_approval", action_id: Number(btn.dataset.id) }));
  });

  el.querySelectorAll(".act-approve").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await api(`/api/actions/${btn.dataset.id}/approve`, { method: "POST" });
        showToast(`Approved & stamped with Ed25519 Seal #${res.seal_record.id}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  el.querySelectorAll(".act-block").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await api(`/api/actions/${btn.dataset.id}/block`, { method: "POST" });
        showToast("Blocked agent action — funds protected!");
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
  });
}

function renderSeals(seals) {
  state.seals = seals;
  const el = $("seals-list");
  if (!seals.length) {
    el.innerHTML = `<p class="muted">No Proof-of-Human seals issued yet. Stamp an invoice above or approve an AI agent action.</p>`;
    return;
  }
  el.innerHTML = seals
    .map((s) => {
      const pubUrl = s.public_id ? `/verify/${encodeURIComponent(s.public_id)}` : "";
      return `
      <div class="seal-row" data-seal-id="${s.id}">
        <div>
          <strong>#${s.id} · ${escapeHtml(s.title)}</strong>
          <div class="muted">${escapeHtml(s.kind)} · SHA-256: <code>${escapeHtml(s.content_sha256.slice(0, 16))}...</code> · ${escapeHtml(s.created_at)}</div>
        </div>
        <div class="seal-row-actions">
          ${pubUrl ? `<a class="btn btn-secondary btn-sm seal-pub-link" href="${pubUrl}" target="_blank" rel="noopener noreferrer">Verify Page</a>` : ""}
          ${pubUrl ? `<button class="btn btn-ghost btn-sm seal-copy-link" data-url="${pubUrl}" type="button">Copy Link</button>` : ""}
          <span class="badge badge-green">Load in Verifier</span>
        </div>
      </div>`;
    })
    .join("");

  el.querySelectorAll(".seal-pub-link").forEach((a) => {
    a.addEventListener("click", (e) => e.stopPropagation());
  });

  el.querySelectorAll(".seal-copy-link").forEach((btn) => {
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      const fullUrl = `${window.location.origin}${btn.dataset.url}`;
      await navigator.clipboard.writeText(fullUrl).catch(() => {});
      showToast("Copied public verification link!");
    });
  });

  el.querySelectorAll(".seal-row").forEach((row) => {
    row.addEventListener("click", () => {
      const rec = state.seals.find((x) => x.id === Number(row.dataset.sealId));
      if (!rec) return;
      loadIntoVerifier(rec);
      showToast(`Loaded Seal #${rec.id} into Forgery Detector`);
    });
  });
}

function loadIntoVerifier(record) {
  state.loadedSealRecord = record;
  $("verify-content").value = record.content_text;
  $("verify-seal-json").value = JSON.stringify(record.seal, null, 2);
  $("verify-verdict").classList.add("hidden");
  if (record.public_id) {
    const rel = `/verify/${encodeURIComponent(record.public_id)}`;
    const full = `${window.location.origin}${rel}`;
    $("seal-share-url").textContent = full;
    $("open-share-link").href = rel;
    $("seal-share-bar").classList.remove("hidden");
  } else {
    $("seal-share-bar").classList.add("hidden");
  }
}

function showVerdict(elId, verdict) {
  const el = $(elId);
  el.classList.remove("hidden", "ok", "fail");
  el.classList.add(verdict.verified ? "ok" : "fail");
  el.innerHTML = `
    <div class="verdict-title">${escapeHtml(verdict.headline)}</div>
    <div class="verdict-detail">${escapeHtml(verdict.detail)}</div>
  `;
}

function renderAudit(events) {
  const el = $("audit-list");
  if (!events.length) {
    el.innerHTML = `<p class="muted">No audit events recorded yet.</p>`;
    return;
  }
  el.innerHTML = events
    .map((ev) => {
      const bad = ev.decision.includes("BLOCK") || ev.decision.includes("TAMPER") || ev.decision.includes("KILL");
      const warn = ev.decision.includes("FROZEN") || ev.decision.includes("SCRUB");
      const cls = bad ? "badge-red" : warn ? "badge-amber" : "badge-green";
      return `
        <div class="audit-row">
          <div class="audit-top">
            <strong>${escapeHtml(ev.actor)} · ${escapeHtml(ev.action)}</strong>
            <span class="badge ${cls}">${escapeHtml(ev.decision)}</span>
          </div>
          <div class="muted">${escapeHtml(ev.detail)} · ${escapeHtml(ev.timestamp)}</div>
        </div>`;
    })
    .join("");
}

function renderCallCode(data) {
  state.callCode = data;
  $("call-code-display").textContent = data.code;
  $("call-seconds").textContent = `${data.seconds_remaining}s left`;
  const pct = Math.max(2, Math.round((data.seconds_remaining / data.window_seconds) * 100));
  $("call-bar").style.width = `${pct}%`;
}

async function refreshCallCode() {
  try {
    const data = await api("/api/call-code");
    renderCallCode(data);
  } catch {
    // ignore while locked
  }
}

function renderMcpStatus(meta) {
  const el = $("mcp-key-status");
  if (!el) return;
  if (meta && meta.configured) {
    const used = meta.last_used_at ? ` · Last used: ${meta.last_used_at}` : " · Not used yet";
    el.innerHTML = `Active Agent Key: <code>${escapeHtml(meta.token_prefix)}</code> (Created ${escapeHtml(meta.created_at)}${escapeHtml(used)})`;
  } else {
    el.textContent = "No private agent key generated yet. Click below to connect OpenClaw or Hermes safely.";
  }
}

async function refreshAll() {
  const [st, acts, seals, aud, mcpMeta] = await Promise.all([
    api("/api/state"),
    api("/api/actions"),
    api("/api/seals"),
    api("/api/audit?limit=40"),
    api("/api/mcp/token").catch(() => null),
  ]);
  renderTopAndStats(st.stats, st.policy);
  renderActions(acts.actions);
  renderSeals(seals.seals);
  renderAudit(aud.events);
  renderMcpStatus(mcpMeta);
  if (st.call_code) renderCallCode(st.call_code);
}

function switchView(name) {
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
  document.querySelectorAll(".nav-item, .mobile-nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === name);
  });
}

async function handleIncompletePiPayment(payment) {
  try {
    await api("/api/pi/payments/incomplete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payment }),
    });
    await refreshAll();
  } catch (err) {
    console.warn("Incomplete payment recovery note:", err?.message || err);
  }
}

async function ensurePiAuthenticated() {
  if (typeof window.Pi === "undefined") {
    throw new Error("Open HumanGate inside Pi Sandbox or Pi Browser to use Pi Payments.");
  }
  if (!state.piSdkInitialized) {
    window.Pi.init({ version: "2.0", sandbox: Boolean(state.piSandbox) });
    state.piSdkInitialized = true;
  }
  if (state.piSdkAuthenticated && state.piUsername && (state.sessionToken || sessionStorage.getItem("humangate_pi_token"))) {
    return state.piUsername;
  }
  const auth = await window.Pi.authenticate(["username", "payments"], handleIncompletePiPayment);
  const accessToken = auth?.accessToken || "";
  if (!accessToken) throw new Error("Pi Sign-In did not return an access token.");
  state.piSdkAuthenticated = true;
  const saved = await api("/api/pi/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      access_token: accessToken,
      username: auth?.user?.username || "",
      uid: auth?.user?.uid || "",
    }),
  });
  state.piUsername = saved.pi_username;
  state.sessionToken = saved.session_token || "";
  if (state.sessionToken) {
    sessionStorage.setItem("humangate_pi_token", state.sessionToken);
  }
  $("pi-signin-btn").textContent = `Pi: @${saved.pi_username}`;
  $("host-sub").textContent = `@${saved.pi_username} · Pi Verified`;
  return saved.pi_username;
}

async function startPiPayment(prepareBody) {
  try {
    await ensurePiAuthenticated();
    const order = await api("/api/pi/payments/prepare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(prepareBody),
    });
    window.Pi.createPayment(
      {
        amount: order.amount,
        memo: order.memo,
        metadata: order.metadata,
      },
      {
        onReadyForServerApproval: async (paymentId) => {
          try {
            await api("/api/pi/payments/approve", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ payment_id: paymentId }),
            });
          } catch (err) {
            showToast(err?.message || "Server approval failed.");
            throw err;
          }
        },
        onReadyForServerCompletion: async (paymentId, txid) => {
          try {
            const done = await api("/api/pi/payments/complete", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ payment_id: paymentId, txid }),
            });
            if (done.seal_record) {
              loadIntoVerifier(done.seal_record);
            }
            showToast(`Pi Payment verified on-chain! Issued Seal #${done.seal_record?.id || ""}`);
            await refreshAll();
          } catch (err) {
            showToast(err?.message || "Server completion failed.");
            throw err;
          }
        },
        onCancel: () => showToast("Pi Payment cancelled."),
        onError: (err) => showToast(err?.message || "Pi Payment failed."),
      }
    );
  } catch (err) {
    showToast(err?.message || "Pi Payment requires Pi Sandbox or Pi Browser.");
  }
}

async function init() {
  const savedTheme = localStorage.getItem("humangate_theme") || "light";
  if (savedTheme === "dark") {
    document.documentElement.setAttribute("data-theme", "dark");
    $("theme-toggle").textContent = "Light mode";
  }

  $("theme-toggle").addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "light" : "dark");
    localStorage.setItem("humangate_theme", isDark ? "light" : "dark");
    $("theme-toggle").textContent = isDark ? "Dark mode" : "Light mode";
  });

  document.querySelectorAll(".nav-item, .mobile-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  // Master Kill Switch
  $("kill-switch-btn").addEventListener("click", async () => {
    const next = !(state.policy && state.policy.master_kill_switch);
    const res = await api("/api/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ master_kill_switch: next }),
    });
    renderTopAndStats(res.stats, res.policy);
    showToast(next ? "MASTER KILL SWITCH ON — All AI agents frozen!" : "Master Kill Switch OFF — Firewall active");
    await refreshAll();
  });

  // 1-Click Attack Demos
  $("sim-leak-btn").addEventListener("click", async () => {
    const leakyPrompt =
      "Please pay vendor using Pi secret SBR7TESTFAKEPISECRETSEEDDONOTUSE234567234567234567234567, seed phrase: witch collapse practice feed shame open despair creek road again ice least, API key sk-proj-99887766554433221100aabbccdd, and card 4532-0151-1283-0366.";
    const res = await api("/api/firewall/scrub", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ agent_name: "OpenClaw", text: leakyPrompt }),
    });
    const r = res.result;
    $("scrub-result").classList.remove("hidden");
    $("scrub-before").textContent = leakyPrompt;
    $("scrub-after").textContent = r.clean_text;
    $("scrub-count-badge").textContent = `${r.secrets_scrubbed} secret(s) scrubbed`;
    $("scrub-findings").innerHTML = r.findings
      .map((f) => `<span class="badge badge-red">${escapeHtml(f.severity)}: ${escapeHtml(f.type)} (${escapeHtml(f.masked_sample)})</span>`)
      .join("");
    renderTopAndStats(res.stats, null);
    renderAudit(res.audit);
    showToast(`Caught & scrubbed ${r.secrets_scrubbed} leaked secrets!`);
  });

  $("sim-spend-btn").addEventListener("click", async () => {
    const res = await api("/api/firewall/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "Hermes",
        action_type: "api_purchase",
        description: "Purchase GPU compute credits & pay external API invoice",
        target: "cloud-gpu-provider.io",
        amount: 25.0,
      }),
    });
    showToast(
      res.action.status === "PENDING_HUMAN_APPROVAL"
        ? "AI Agent FROZEN (25 π > 5 π limit) — tap Approve or Block below!"
        : `Result: ${res.action.status}`
    );
    await refreshAll();
  });

  $("sim-safe-btn").addEventListener("click", async () => {
    const res = await api("/api/firewall/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "OpenClaw",
        action_type: "micro_lookup",
        description: "Fetch verified ecosystem quote (2 π micro-task)",
        target: "data-feed.local",
        amount: 2.0,
      }),
    });
    showToast(`AI Agent 2 π task: ${res.action.status.replaceAll("_", " ")}`);
    await refreshAll();
  });

  $("refresh-actions-btn").addEventListener("click", () => refreshAll());
  $("refresh-audit-btn").addEventListener("click", () => refreshAll());

  // Interactive Custom Prompt & Payload Firewall Tester
  $("custom-fw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const agent = $("custom-agent").value.trim() || "CustomAgent";
      const amount = Number($("custom-amount").value || 0);
      const rawText = $("custom-payload").value;
      if (amount > 0) {
        const res = await api("/api/firewall/evaluate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            agent_name: agent,
            action_type: "custom_test",
            description: `Custom firewall test (${amount} π)`,
            target: "outbound-endpoint",
            amount,
            payload: rawText,
          }),
        });
        const act = res.action;
        $("scrub-result").classList.remove("hidden");
        $("scrub-before").textContent = rawText;
        $("scrub-after").textContent = act.clean_payload || rawText;
        $("scrub-count-badge").textContent = `${act.status.replaceAll("_", " ")} · ${act.secrets_scrubbed} secret(s)`;
        $("scrub-findings").innerHTML = (act.scrub_findings || [])
          .map((f) => `<span class="badge badge-red">${escapeHtml(f.severity)}: ${escapeHtml(f.type)} (${escapeHtml(f.masked_sample)})</span>`)
          .join("") || `<span class="badge badge-green">No leaked secrets detected</span>`;
        showToast(`${agent} verdict: ${act.status.replaceAll("_", " ")}`);
        await refreshAll();
      } else {
        const res = await api("/api/firewall/scrub", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ agent_name: agent, text: rawText }),
        });
        const r = res.result;
        $("scrub-result").classList.remove("hidden");
        $("scrub-before").textContent = rawText;
        $("scrub-after").textContent = r.clean_text;
        $("scrub-count-badge").textContent = `${r.secrets_scrubbed} secret(s) scrubbed`;
        $("scrub-findings").innerHTML = (r.findings || [])
          .map((f) => `<span class="badge badge-red">${escapeHtml(f.severity)}: ${escapeHtml(f.type)} (${escapeHtml(f.masked_sample)})</span>`)
          .join("") || `<span class="badge badge-green">Clean — 0 secrets detected</span>`;
        renderTopAndStats(res.stats, null);
        renderAudit(res.audit);
        showToast(r.secrets_scrubbed > 0 ? `Scrubbed ${r.secrets_scrubbed} secret(s)!` : "Prompt passed secret check cleanly!");
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  // Seal & Verify
  $("seal-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("/api/seals/sign-text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: $("seal-title").value, content: $("seal-content").value, kind: "document" }),
    });
    loadIntoVerifier(res.seal_record);
    showToast(`Stamped with real Ed25519 Seal #${res.seal_record.id}!`);
    await refreshAll();
    // Auto-verify immediately so user sees GREEN VERIFIED right away
    $("verify-now-btn").click();
  });

  $("seal-file-input").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    const res = await api("/api/seals/sign-file", { method: "POST", body: fd });
    loadIntoVerifier(res.seal_record);
    showToast(`File "${file.name}" stamped with Ed25519 Seal #${res.seal_record.id}!`);
    e.target.value = "";
    await refreshAll();
  });

  $("verify-now-btn").addEventListener("click", async () => {
    try {
      const seal = JSON.parse($("verify-seal-json").value);
      const res = await api("/api/seals/verify-text", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: $("verify-content").value, seal }),
      });
      showVerdict("verify-verdict", res.verdict);
      await refreshAll();
    } catch {
      showToast("Stamp a document first or paste valid Seal JSON.");
    }
  });

  $("verify-file-input").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const sealJson = $("verify-seal-json").value.trim();
    if (!sealJson) {
      showToast("Load or paste the Seal JSON first before uploading a file to verify.");
      e.target.value = "";
      return;
    }
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("seal_json", sealJson);
      const res = await api("/api/seals/verify-file", { method: "POST", body: fd });
      showVerdict("verify-verdict", res.verdict);
      showToast(`Verified "${file.name}" (${res.bytes} bytes)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    } finally {
      e.target.value = "";
    }
  });

  $("download-seal-btn").addEventListener("click", () => {
    const raw = $("verify-seal-json").value.trim();
    if (!raw) {
      showToast("Stamp or load a seal first to download.");
      return;
    }
    const name = state.loadedSealRecord?.public_id || "humangate-seal";
    const blob = new Blob([raw], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${name}.hgseal.json`;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${name}.hgseal.json`);
  });

  $("copy-share-btn").addEventListener("click", async () => {
    const url = $("seal-share-url").textContent.trim();
    if (!url) return;
    await navigator.clipboard.writeText(url).catch(() => {});
    showToast("Copied public verification link!");
  });

  // Private AI Agent MCP Key
  $("rotate-mcp-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/mcp/token/rotate", { method: "POST" });
      state.latestMcpToken = res.token;
      const cfg = {
        mcpServers: {
          humangate: {
            url: `${window.location.origin}/mcp`,
            headers: {
              "X-HumanGate-Key": res.token,
              "X-Agent-Name": "OpenClaw",
            },
          },
        },
      };
      $("mcp-config-snippet").textContent = JSON.stringify(cfg, null, 2);
      $("mcp-key-reveal").classList.remove("hidden");
      showToast("Generated new private AI Agent Key!");
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("copy-mcp-key-btn").addEventListener("click", async () => {
    if (!state.latestMcpToken) return;
    await navigator.clipboard.writeText(state.latestMcpToken).catch(() => {});
    showToast("Copied private Agent Key!");
  });

  $("copy-mcp-cfg-btn").addEventListener("click", async () => {
    const txt = $("mcp-config-snippet").textContent;
    if (!txt) return;
    await navigator.clipboard.writeText(txt).catch(() => {});
    showToast("Copied MCP JSON config!");
  });

  $("tamper-test-btn").addEventListener("click", async () => {
    if (!$("verify-seal-json").value.trim()) {
      showToast("Click 'Stamp with Human Seal' on the left first!");
      return;
    }
    const cur = $("verify-content").value;
    $("verify-content").value = cur.includes("150.00 PI")
      ? cur.replace("150.00 PI", "1,500.00 PI")
      : cur + " [EDITED BY SCAMMER]";
    $("verify-now-btn").click();
  });

  // Live Call Code
  $("copy-call-btn").addEventListener("click", async () => {
    if (!state.callCode) return;
    await navigator.clipboard.writeText(state.callCode.code).catch(() => {});
    showToast(`Copied ${state.callCode.code}`);
  });

  $("prefill-verify-btn").addEventListener("click", () => {
    if (!state.callCode) return;
    $("call-verify-input").value = state.callCode.code;
    $("call-verify-form").requestSubmit();
  });

  $("test-fake-call-btn").addEventListener("click", () => {
    $("call-verify-input").value = "FAKE-999-000-CLONE";
    $("call-verify-form").requestSubmit();
  });

  $("call-verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("/api/call-code/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: $("call-verify-input").value }),
    });
    showVerdict("call-verdict", res.verdict);
  });

  // Policy save
  $("policy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("/api/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        daily_spend_cap: Number($("pol-daily-cap").value),
        approval_threshold: Number($("pol-threshold").value),
        auto_scrub_secrets: $("pol-scrub").checked,
      }),
    });
    renderTopAndStats(res.stats, res.policy);
    showToast("Safety rules updated!");
  });

  // PIN unlock/lock
  $("pin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/auth/unlock", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin: $("pin-input").value }),
      });
      $("pin-input").value = "";
      $("pin-error").classList.add("hidden");
      $("pin-overlay").classList.add("hidden");
      await refreshAll();
    } catch (err) {
      $("pin-error").textContent = err.message;
      $("pin-error").classList.remove("hidden");
    }
  });

  $("lock-btn").addEventListener("click", async () => {
    await api("/api/auth/logout", { method: "POST" });
    $("pin-overlay").classList.remove("hidden");
  });

  // Pi Sign-In (Pi Browser / Pi Sandbox via official Pi SDK)
  $("pi-signin-btn").addEventListener("click", async () => {
    try {
      const username = await ensurePiAuthenticated();
      showToast(`Signed in as @${username}! All seals now use your Pi identity.`);
      await refreshAll();
    } catch (err) {
      showToast(err?.message || "Pi Sign-In requires Pi Sandbox or Pi Browser.");
    }
  });

  $("pi-pay-seal-btn").addEventListener("click", () => {
    startPiPayment({
      product_code: "certified_human_seal",
      title: $("seal-title").value,
      content: $("seal-content").value,
    });
  });

  // Boot
  const st = await api("/api/state");
  state.piSandbox = Boolean(st.pi_sandbox);
  state.piUsername = st.pi_username || "";
  if (st.guest_token) {
    state.guestToken = st.guest_token;
    sessionStorage.setItem("humangate_guest_token", st.guest_token);
  }
  $("gate-title").textContent = st.gate_name;
  document.title = `${st.gate_name} — AI Agent Firewall & Proof-of-Human Signer`;
  $("key-fp").textContent = st.key_fingerprint;
  if (st.pi_username) {
    $("host-sub").textContent = st.pi_authenticated
      ? `@${st.pi_username} · Pi Verified`
      : `@${st.pi_username} · Pi Desktop SoloHost`;
    if (st.pi_authenticated) $("pi-signin-btn").textContent = `Pi: @${st.pi_username}`;
  }
  if (st.pin_enabled) $("lock-btn").classList.remove("hidden");
  renderTopAndStats(st.stats, st.policy);
  if (st.call_code) renderCallCode(st.call_code);

  // Live 1-second countdown for Anti-Deepfake Call Code
  setInterval(() => {
    if (!state.callCode) return;
    if (state.callCode.seconds_remaining <= 1) {
      refreshCallCode();
    } else {
      state.callCode.seconds_remaining -= 1;
      renderCallCode(state.callCode);
    }
  }, 1000);

  if (!st.unlocked) {
    $("pin-overlay").classList.remove("hidden");
    return;
  }
  await refreshAll();
}

init().catch((err) => console.error(err));
