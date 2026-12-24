# VaultDesk

**Private, 100% local AI Document & Receipt Vault + Guarded MCP Server for Pi Desktop SoloHost.**
Built for **Pi Next Hackathon** (SoloHost Track).

Pioneers juggle apartment leases, client invoices, software receipts, and warranties—yet every cloud AI document app forces you to upload private records to remote servers and pay $20/month. **VaultDesk** runs entirely inside your own isolated **Pi Desktop SoloHost** container (0 bytes outbound by default) and is reachable anywhere on your phone through **Pi Browser via SoloHost Remote**.

---

## Key Features

- **100% Local Data Sovereignty (0 B Outbound):** Zero cloud API calls, zero external fonts/CDNs, zero telemetry. Everything—PDF/text parsing, structured extraction, SQLite FTS5 indexing, and audit logs—stays in your local SoloHost Docker volume (`/data/vaultdesk.db`).
- **Instant Document & Receipt Extraction:** Upload PDF, TXT, Markdown, CSV, or JSON files (or click **Load Sample Pack** for a 1-click walkthrough). Automatically extracts vendor, totals, currency, category, and renewal/expiry deadlines.
- **Plain-English Q&A with Clickable Citations:** Ask natural questions (e.g., *"When does my apartment lease auto-renew, and how much did I spend on software?"*) and click any citation to jump straight to the highlighted page and line.
- **Guarded Local MCP Server (`/mcp`) for OpenClaw & Hermes:** Exposes a real JSON-RPC 2.0 MCP endpoint with 3 policy modes (`off`, `summaries_only`, `read_only_citations`), permanently blocks raw document export (`vault_export_raw_document`), and logs every single agent query live.
- **Optional Local LLM Enhancement:** Works out of the box with zero external dependencies, or optionally connects to a local loopback/LAN OpenAI-compatible endpoint (Ollama / Docker Model Runner) configured in SoloHost's install form.
- **Mobile-Ready for SoloHost Remote:** Responsive layout engineered for both Pi Desktop's embedded App Tab and mobile Pi Browser remote sessions, plus optional local PIN protection.

---

## Architecture

```text
[Pi Browser (Mobile via SoloHost Remote)]  <--->  [Pi Desktop SoloHost Container (127.0.0.1:18420 -> :8080)]
                                                         │
                                    ┌────────────────────┼────────────────────┐
                                    ▼                    ▼                    ▼
                          FastAPI Web UI & API     Local Extractor      Guarded MCP (/mcp)
                          (/, /privacy, /api/*)   (pypdf + SQLite FTS5) (OpenClaw / Hermes)
                                    └────────────────────┼────────────────────┘
                                                         ▼
                                            Named Volume (/data/vaultdesk.db)
                                              Verified: 0 B Outbound Egress
```

### What Is Real vs. Optional
- **100% Real & Working Out-of-the-Box:** PDF/text ingestion, local field extraction, SQLite FTS5 search, cited Q&A, spend/deadline dashboard, PIN auth, JSON-RPC 2.0 `/mcp` server with policy enforcement, live audit log, Privacy Policy (`/privacy`), and SoloHost `docker-compose.yml` + `config_options.yml` validated by Pi's official validator.
- **Optional Operator Enhancement:** Local LLM generative synthesis via `LOCAL_LLM_URL` (falls back seamlessly to the deterministic local FTS5 engine when blank or offline).

---

## Install on Pi Desktop (SoloHost)

1. Open **Pi Desktop (v0.6.4+)** → **SoloHost**.
2. Paste [solohost/docker-compose.yml](solohost/docker-compose.yml) and [solohost/config_options.yml](solohost/config_options.yml).
3. Choose your Vault display name, optional Access PIN, and Guarded MCP mode in the SoloHost form and click **Install**.
4. Open VaultDesk in Pi Desktop's App Tab—or open it from your phone via **Pi Browser (SoloHost Remote)**.

---

## Run Locally (Development)

```bash
cp .env.example .env
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` (and `/privacy` for the built-in Privacy Policy).

Run the automated test suite:

```bash
pytest -v
```

---

## License

[MIT](LICENSE)
