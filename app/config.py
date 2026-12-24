"""Runtime configuration loaded from SoloHost environment variables."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

VALID_MCP_MODES = {"off", "summaries_only", "read_only_citations"}


@dataclass
class Settings:
    vault_title: str
    vault_pin: str
    mcp_mode: str
    local_llm_url: str
    local_llm_model: str
    pi_username: str
    data_dir: Path
    session_secret: str

    @property
    def pin_enabled(self) -> bool:
        return bool(self.vault_pin.strip())

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vaultdesk.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "files"


def load_settings() -> Settings:
    data_dir = Path(os.getenv("DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "files").mkdir(parents=True, exist_ok=True)

    mcp_mode = os.getenv("MCP_MODE", "summaries_only").strip().lower()
    if mcp_mode not in VALID_MCP_MODES:
        mcp_mode = "summaries_only"

    secret_file = data_dir / ".session_secret"
    if secret_file.exists():
        session_secret = secret_file.read_text(encoding="utf-8").strip()
    else:
        session_secret = secrets.token_hex(32)
        secret_file.write_text(session_secret, encoding="utf-8")

    return Settings(
        vault_title=(os.getenv("VAULT_TITLE") or "VaultDesk").strip() or "VaultDesk",
        vault_pin=(os.getenv("VAULT_PIN") or "").strip(),
        mcp_mode=mcp_mode,
        local_llm_url=(os.getenv("LOCAL_LLM_URL") or "").strip().rstrip("/"),
        local_llm_model=(os.getenv("LOCAL_LLM_MODEL") or "").strip(),
        pi_username=(os.getenv("PI_USERNAME") or "").strip(),
        data_dir=data_dir,
        session_secret=session_secret,
    )
