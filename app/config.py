"""Runtime configuration loaded from SoloHost or cloud environment variables."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def _parse_float(raw: str | None, default: float) -> float:
    try:
        v = float((raw or "").strip())
        return v if v >= 0 else default
    except ValueError:
        return default


def _parse_bool(raw: str | None, default: bool = True) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "enabled"}


@dataclass
class Settings:
    gate_name: str
    gate_pin: str
    daily_spend_cap: float
    approval_threshold: float
    auto_scrub_secrets: bool
    pi_username: str
    pi_sandbox: bool
    pi_validation_key: str
    pi_network_api_key: str
    master_seed: str
    data_dir: Path
    session_secret: str

    @property
    def pin_enabled(self) -> bool:
        return bool(self.gate_pin.strip())

    @property
    def db_path(self) -> Path:
        return self.data_dir / "humangate.db"

    @property
    def key_path(self) -> Path:
        return self.data_dir / "humangate_ed25519.pem"

    @property
    def call_secret_path(self) -> Path:
        return self.data_dir / ".call_handshake_secret"


def load_settings() -> Settings:
    data_dir = Path(os.getenv("DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)

    master_seed = (os.getenv("HUMANGATE_MASTER_SEED") or "").strip()

    secret_file = data_dir / ".session_secret"
    if master_seed:
        import hashlib
        session_secret = hashlib.sha256(f"humangate-session:{master_seed}".encode("utf-8")).hexdigest()
    elif secret_file.exists():
        session_secret = secret_file.read_text(encoding="utf-8").strip()
    else:
        session_secret = secrets.token_hex(32)
        secret_file.write_text(session_secret, encoding="utf-8")

    return Settings(
        gate_name=(os.getenv("GATE_NAME") or "HumanGate").strip() or "HumanGate",
        gate_pin=(os.getenv("GATE_PIN") or "").strip(),
        daily_spend_cap=_parse_float(os.getenv("DAILY_SPEND_CAP"), 25.0),
        approval_threshold=_parse_float(os.getenv("APPROVAL_THRESHOLD"), 5.0),
        auto_scrub_secrets=_parse_bool(os.getenv("AUTO_SCRUB_SECRETS"), True),
        pi_username=(os.getenv("PI_USERNAME") or "").strip(),
        pi_sandbox=_parse_bool(os.getenv("PI_SANDBOX"), True),
        pi_validation_key=(os.getenv("PI_VALIDATION_KEY") or "").strip(),
        pi_network_api_key=(os.getenv("PI_NETWORK_API_KEY") or "").strip(),
        master_seed=master_seed,
        data_dir=data_dir,
        session_secret=session_secret,
    )
