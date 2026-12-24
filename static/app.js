/* VaultDesk Frontend — 100% self-contained, zero external network calls */
const state = {
  config: null,
  documents: [],
  insights: null,
  activeDocId: null,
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

function formatMarkdownLight(text) {
  return escapeHtml(text)
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\n/g, "<br />");
}

function formatMoney(amount, currency = "USD") {
  if (amount === null || amount === undefined) return "—";
  const sym = currency === "EUR" ? "€" : currency === "GBP" ? "£" : "$";
  return `${sym}${Number(amount).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function mcpLabel(mode) {
  if (mode === "off") return "MCP: Off";
  if (mode === "read_only_citations") return "MCP: Read-Only Citations";
  return "MCP: Guarded Summaries";
}

async function api(path, options = {}) {
  const res = await fetch(path, { credentials: "same-origin", ...options });
  if (res.status === 401 && path !== "/api/auth/unlock") {
    $("pin-overlay").classList.remove("hidden");
    throw new Error("Locked");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || "Request failed");
  return data;
}

function updateSovereigntyUI(sov, mcpMode) {
  if (sov) {
    $("sov-bytes").textContent = formatBytes(sov.outbound_bytes || 0);
    $("sov-db").textContent = formatBytes(sov.db_size_bytes || 0);
    $("top-sov-text").textContent = `${formatBytes(sov.outbound_bytes || 0)} Outbound · Local Only`;
    $("m-blocked").textContent = sov.blocked_requests ?? 0;
    $("m-docs").textContent = sov.document_count ?? 0;
    $("nav-doc-count").textContent = sov.document_count ?? 0;
  }
  if (mcpMode) {
    $("mcp-pill").textContent = mcpLabel(mcpMode);
    document.querySelectorAll('input[name="mcp_mode"]').forEach((r) => {
      r.checked = r.value === mcpMode;
    });
  }
}

function renderInsights(insights) {
  if (!insights) return;
  state.insights = insights;
  $("m-docs").textContent = insights.document_count;
  $("nav-doc-count").textContent = insights.document_count;
  $("m-spend").textContent = formatMoney(insights.total_tracked_spend, insights.currency);
  $("m-deadlines").textContent = insights.deadlines.length;

  const dlEl = $("deadlines-list");
  if (!insights.deadlines.length) {
    dlEl.innerHTML = `<p class="muted">No deadlines indexed yet. Click <strong>Load Sample Pack</strong> or upload a lease/invoice.</p>`;
  } else {
    dlEl.innerHTML = insights.deadlines
      .map((d) => {
        const badgeCls =
          d.urgency === "overdue" || d.urgency === "urgent"
            ? "badge-red"
            : d.urgency === "soon"
            ? "badge-amber"
            : "badge-green";
        const daysTxt =
          d.days_left === null
            ? d.due_date
            : d.days_left < 0
            ? `${Math.abs(d.days_left)}d overdue`
            : `${d.days_left}d left · ${d.due_date}`;
        return `
          <div class="deadline-row" data-doc-id="${d.document_id}">
            <div>
              <div class="deadline-title">${escapeHtml(d.title)}</div>
              <div class="deadline-note">${escapeHtml(d.note || d.vendor)}</div>
            </div>
            <span class="badge ${badgeCls}">${escapeHtml(daysTxt)}</span>
          </div>`;
      })
      .join("");
    dlEl.querySelectorAll(".deadline-row").forEach((row) => {
      row.addEventListener("click", () => openDocument(Number(row.dataset.docId)));
    });
  }

  const barsEl = $("spend-bars");
  if (!insights.spend_by_category.length) {
    barsEl.innerHTML = `<p class="muted">No expense amounts extracted yet.</p>`;
  } else {
    const maxVal = Math.max(...insights.spend_by_category.map((c) => c.total), 1);
    barsEl.innerHTML = insights.spend_by_category
      .map((c) => {
        const pct = Math.max(8, Math.round((c.total / maxVal) * 100));
        return `
          <div class="bar-row">
            <div class="bar-label">
              <span>${escapeHtml(c.category)}</span>
              <strong>${formatMoney(c.total)}</strong>
            </div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
          </div>`;
      })
      .join("");
  }
}

function renderDocuments(docs) {
  state.documents = docs;
  const el = $("documents-list");
  if (!docs.length) {
    el.innerHTML = `<p class="muted">Your local vault is empty. Drop a PDF/receipt above or click <strong>Load Sample Pack</strong>.</p>`;
    return;
  }
  el.innerHTML = docs
    .map(
      (d) => `
      <article class="doc-card" data-doc-id="${d.id}">
        <div class="doc-card-head">
          <span class="badge">${escapeHtml(d.category)}</span>
          <span class="muted">${escapeHtml(d.doc_type.toUpperCase())}</span>
        </div>
        <div class="doc-title">${escapeHtml(d.title)}</div>
        <div class="doc-meta-row">
          <span>${escapeHtml(d.vendor || "Local file")}</span>
          <strong>${formatMoney(d.amount, d.currency)}</strong>
        </div>
        <div class="doc-meta-row">
          <span>${d.due_date ? `Due: ${escapeHtml(d.due_date)}` : escapeHtml(d.doc_date || "Indexed")}</span>
          <span>${d.page_count}p</span>
        </div>
      </article>`
    )
    .join("");
  el.querySelectorAll(".doc-card").forEach((card) => {
    card.addEventListener("click", () => openDocument(Number(card.dataset.docId)));
  });
}

function renderAudit(events) {
  const el = $("audit-list");
  if (!events.length) {
    el.innerHTML = `<p class="muted">No local audit events yet.</p>`;
    return;
  }
  el.innerHTML = events
    .map((ev) => {
      const cls = ev.decision === "BLOCKED" ? "badge-red" : "badge-green";
      return `
        <div class="audit-row">
          <div class="audit-top">
            <strong>${escapeHtml(ev.actor)} · ${escapeHtml(ev.action)}</strong>
            <span class="badge ${cls}">${escapeHtml(ev.decision)}</span>
          </div>
          <div class="muted">${escapeHtml(ev.detail || ev.target)} · ${escapeHtml(ev.timestamp)}</div>
        </div>`;
    })
    .join("");
}

async function openDocument(docId, highlightPage = null, highlightLine = null) {
  try {
    const { document: doc } = await api(`/api/documents/${docId}`);
    state.activeDocId = doc.id;
    $("drawer-cat").textContent = doc.category;
    $("drawer-title").textContent = doc.title;
    $("drawer-meta").innerHTML = `
      <div><span class="muted">Vendor</span><br/><strong>${escapeHtml(doc.vendor || "—")}</strong></div>
      <div><span class="muted">Amount</span><br/><strong>${formatMoney(doc.amount, doc.currency)}</strong></div>
      <div><span class="muted">Document Date</span><br/><strong>${escapeHtml(doc.doc_date || "—")}</strong></div>
      <div><span class="muted">Deadline / Renewal</span><br/><strong>${escapeHtml(doc.due_date || "—")}</strong></div>
    `;
    $("drawer-body").innerHTML = (doc.chunks || [])
      .map((ch) => {
        const isHit = highlightPage && ch.page_num === highlightPage && ch.line_start === highlightLine;
        return `
          <div class="chunk-block ${isHit ? "highlighted" : ""}">
            <div class="chunk-label">Page ${ch.page_num} · Line ${ch.line_start}</div>
            <div>${escapeHtml(ch.content)}</div>
          </div>`;
      })
      .join("");
    $("drawer").classList.remove("hidden");
  } catch (err) {
    showToast(err.message);
  }
}

async function refreshAll() {
  const [ins, docs, aud] = await Promise.all([
    api("/api/insights"),
    api(
      `/api/documents?category=${encodeURIComponent($("doc-category").value)}&search=${encodeURIComponent(
        $("doc-search").value
      )}`
    ),
    api("/api/audit?limit=40"),
  ]);
  renderInsights(ins.insights);
  renderDocuments(docs.documents);
  renderAudit(aud.events);
  updateSovereigntyUI(ins.sovereignty, aud.mcp_mode);
}

async function runQuery(question) {
  const q = question.trim();
  if (!q) return;
  $("ask-input").value = q;
  try {
    const res = await api("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: q }),
    });
    $("answer-box").classList.remove("hidden");
    $("answer-engine").textContent = res.engine;
    $("answer-text").innerHTML = formatMarkdownLight(res.answer);
    $("citation-list").innerHTML = (res.citations || [])
      .map(
        (c, i) => `
        <button type="button" class="citation-item" data-doc-id="${c.document_id}" data-page="${c.page_num}" data-line="${c.line_start}">
          <div class="citation-top">
            <span>[${i + 1}] ${escapeHtml(c.title)}</span>
            <span class="badge">p.${c.page_num} · line ${c.line_start}</span>
          </div>
          <div class="citation-excerpt">${escapeHtml(c.excerpt)}</div>
        </button>`
      )
      .join("");
    $("citation-list").querySelectorAll(".citation-item").forEach((btn) => {
      btn.addEventListener("click", () =>
        openDocument(Number(btn.dataset.docId), Number(btn.dataset.page), Number(btn.dataset.line))
      );
    });
    updateSovereigntyUI(res.sovereignty, null);
  } catch (err) {
    showToast(err.message);
  }
}

async function uploadFile(file) {
  if (!file) return;
  const form = new FormData();
  form.append("file", file);
  try {
    const res = await api("/api/documents/upload", { method: "POST", body: form });
    showToast(`Indexed "${res.document.title}" locally (0 B outbound)`);
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
}

function switchView(name) {
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
  document.querySelectorAll(".nav-item, .mobile-nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === name);
  });
}

async function init() {
  // Theme restore
  const savedTheme = localStorage.getItem("vaultdesk_theme") || "light";
  if (savedTheme === "dark") {
    document.documentElement.setAttribute("data-theme", "dark");
    $("theme-toggle").textContent = "Light mode";
  }

  $("theme-toggle").addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "light" : "dark");
    localStorage.setItem("vaultdesk_theme", isDark ? "light" : "dark");
    $("theme-toggle").textContent = isDark ? "Dark mode" : "Light mode";
  });

  document.querySelectorAll(".nav-item, .mobile-nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  $("ask-form").addEventListener("submit", (e) => {
    e.preventDefault();
    runQuery($("ask-input").value);
  });

  document.querySelectorAll(".chip").forEach((c) => {
    c.addEventListener("click", () => runQuery(c.dataset.q));
  });

  $("sample-pack-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/documents/sample-pack", { method: "POST" });
      renderInsights(res.insights);
      renderDocuments(res.documents);
      updateSovereigntyUI(res.sovereignty, null);
      showToast(res.added ? `Loaded ${res.added} sample documents locally` : "Sample pack already loaded");
      const aud = await api("/api/audit?limit=40");
      renderAudit(aud.events);
    } catch (err) {
      showToast(err.message);
    }
  });

  $("open-upload-btn").addEventListener("click", () => $("note-modal").classList.remove("hidden"));
  $("quick-note-btn").addEventListener("click", () => $("note-modal").classList.remove("hidden"));
  $("browse-btn").addEventListener("click", () => $("file-input").click());
  $("note-upload-switch").addEventListener("click", () => {
    $("note-modal").classList.add("hidden");
    $("file-input").click();
  });
  $("file-input").addEventListener("change", (e) => {
    if (e.target.files[0]) uploadFile(e.target.files[0]);
    e.target.value = "";
  });

  const dz = $("dropzone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0]);
  });

  $("note-modal-close").addEventListener("click", () => $("note-modal").classList.add("hidden"));
  $("note-modal-bg").addEventListener("click", () => $("note-modal").classList.add("hidden"));
  $("note-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/documents/note", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: $("note-title").value, content: $("note-content").value }),
      });
      $("note-title").value = "";
      $("note-content").value = "";
      $("note-modal").classList.add("hidden");
      showToast(`Saved "${res.document.title}" locally`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $("doc-search").addEventListener("input", () => refreshAll().catch(() => {}));
  $("doc-category").addEventListener("change", () => refreshAll().catch(() => {}));

  $("drawer-close-btn").addEventListener("click", () => $("drawer").classList.add("hidden"));
  $("drawer-close-bg").addEventListener("click", () => $("drawer").classList.add("hidden"));
  $("drawer-delete-btn").addEventListener("click", async () => {
    if (!state.activeDocId) return;
    try {
      await api(`/api/documents/${state.activeDocId}`, { method: "DELETE" });
      $("drawer").classList.add("hidden");
      showToast("Deleted document from local vault");
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.querySelectorAll('input[name="mcp_mode"]').forEach((radio) => {
    radio.addEventListener("change", async () => {
      try {
        const res = await api("/api/mcp/settings", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mcp_mode: radio.value }),
        });
        updateSovereigntyUI(res.sovereignty, res.mcp_mode);
        showToast(`MCP policy updated: ${mcpLabel(res.mcp_mode)}`);
        const aud = await api("/api/audit?limit=40");
        renderAudit(aud.events);
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  document.querySelectorAll(".sim-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const tool = btn.dataset.tool;
      const agent = btn.textContent.startsWith("Hermes") ? "Hermes" : "OpenClaw";
      const args =
        tool === "vault_search_citations"
          ? { query: "lease auto-renew" }
          : tool === "vault_export_raw_document"
          ? { document_id: 1 }
          : {};
      try {
        const res = await api("/api/mcp/simulate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ agent_name: agent, tool_name: tool, arguments: args }),
        });
        const out = $("sim-output");
        out.classList.remove("hidden");
        out.textContent = JSON.stringify(res.response, null, 2);
        renderAudit(res.audit);
        updateSovereigntyUI(res.sovereignty, null);
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  $("refresh-audit-btn").addEventListener("click", async () => {
    const aud = await api("/api/audit?limit=40");
    renderAudit(aud.events);
    updateSovereigntyUI(aud.sovereignty, aud.mcp_mode);
  });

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

  // Boot config
  const cfg = await api("/api/config");
  state.config = cfg;
  $("vault-title").textContent = cfg.vault_title;
  document.title = `${cfg.vault_title} — Private Local Document Vault`;
  if (cfg.pi_username) {
    $("host-sub").textContent = `@${cfg.pi_username} · Pi Desktop SoloHost`;
  }
  if (cfg.pin_enabled) {
    $("lock-btn").classList.remove("hidden");
  }
  updateSovereigntyUI(cfg.sovereignty, cfg.mcp_mode);
  if (!cfg.unlocked) {
    $("pin-overlay").classList.remove("hidden");
    return;
  }
  await refreshAll();
}

init().catch((err) => console.error(err));
