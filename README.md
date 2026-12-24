# HumanGate

**The AI Agent Firewall, Phone Kill-Switch & Cryptographic Proof-of-Human Signer for Pi Desktop SoloHost.**
Built for **Pi Next Hackathon** (SoloHost Track) — inspired by Y Combinator's *Agentic Commerce & Sub-Wallets* and *Proof of Humanity* Requests for Startups.

Autonomous AI agents like **OpenClaw** and **Hermes** can accidentally leak wallet seed phrases or burn your budget overnight—while AI voice clones and forged invoices make it impossible to tell what a real human actually approved. **HumanGate** runs 100% locally inside your isolated **Pi Desktop SoloHost** container with an **Ed25519 signing key that never leaves your computer**, and puts your live Approval Remote & Anti-Deepfake Call Code right on your phone via **Pi Browser (SoloHost Remote)**.

---

## Why a Normal LLM Cannot Do This

1. **Live Secret & Seed-Phrase Scrubber:** Intercepts outbound AI agent prompts and redacts 12/24-word wallet seed phrases, hex private keys, API keys (`sk-...`, `ghp_...`, `AKIA...`), and payment cards *before* they leave your computer.
2. **Spend-Cap Freeze & 1-Tap Phone Kill-Switch:** Enforces daily spend limits and single-action thresholds. Actions above your limit freeze mid-flight until you tap **Approve & Seal** (which stamps an Ed25519 Proof-of-Human receipt) or **Block**—plus a top-bar **Master Kill Switch** that freezes every agent instantly.
3. **Real Ed25519 Proof-of-Human Signing & Tamper Detector:** Stamp any invoice, contract, message, or file with a cryptographic seal backed by your local SoloHost key. Change even **one single digit** (`150.00 PI` -> `1,500.00 PI`) and verification immediately triggers **RED: TAMPERED / ALTERED**.
4. **Live 60-Second Anti-Deepfake Call Code:** Rotating spoken human handshake code (`WORD-123-456-WORD`) generated strictly on your Pi Desktop so anyone on a voice/video call can prove in 5 seconds they are speaking with the real human, not an AI voice clone.
5. **Local JSON-RPC 2.0 MCP Server (`/mcp`):** Connects directly to OpenClaw, Hermes, or any SoloHost agent (`humangate_request_spend`, `humangate_scrub_prompt`, `humangate_check_call_code`).

---

## Architecture

```text
[OpenClaw / Hermes on SoloHost] ──POST /mcp──► [HumanGate Firewall & Signer (127.0.0.1:18430 -> :8080)]
                                                         │
        ┌────────────────────────────────────────────────┼────────────────────────────────────┐
        ▼                                                ▼                                    ▼
 Secret & Seed Scrubber                       Spend Cap + Freeze Queue               Ed25519 Signer & 60s Call Code
 (Regex/PII Redaction)                  (Approve/Kill from Pi Browser Remote)        (Local Private Key in /data)
```

---

## Install on Pi Desktop (SoloHost)

1. Open **Pi Desktop (v0.6.4+)** → **SoloHost**.
2. Paste [solohost/docker-compose.yml](solohost/docker-compose.yml) and [solohost/config_options.yml](solohost/config_options.yml).
3. Set your Daily Spend Cap, Approval Threshold, Secret Scrubbing, and optional PIN, then click **Install**.
4. Open HumanGate in Pi Desktop or remotely on your phone via **Pi Browser (SoloHost Remote)**.

---

## Run Locally

```bash
cp .env.example .env
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8080
```

Run tests:

```bash
pytest -v
```

## License

[MIT](LICENSE)
