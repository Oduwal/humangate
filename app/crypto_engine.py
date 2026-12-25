"""Real local Ed25519 Proof-of-Human signing, tamper detection & per-owner 60s Anti-Deepfake Call Code."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CALL_WORDS = [
    "AMBER", "ANCHOR", "ATLAS", "BEACON", "BIRCH", "CANYON", "CEDAR", "COBALT",
    "COMET", "CORAL", "CREST", "DELTA", "EMBER", "FALCON", "FJORD", "FLINT",
    "FOREST", "GLACIER", "GRANITE", "HARBOR", "HORIZON", "INDIGO", "IVORY", "JADE",
    "KESTREL", "LAGOON", "LANTERN", "LAUREL", "LOTUS", "MAPLE", "MARBLE", "MEADOW",
    "METEOR", "NEBULA", "NORDIC", "OASIS", "OLIVE", "ONYX", "ORBIT", "OSPREY",
    "PEBBLE", "PHOENIX", "PINE", "PRISM", "QUARTZ", "RAPIDS", "REDWOOD", "RIDGE",
    "RIVER", "SAFFRON", "SEAGLASS", "SEQUOIA", "SIERRA", "SILVER", "SOLAR", "SPRUCE",
    "SUMMIT", "TIMBER", "TOPAZ", "TUNDRA", "VALLEY", "VELVET", "WILLOW", "ZEPHYR",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hkdf_derive(master_seed: str, info: bytes, length: int = 32) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=b"humangate-v1-salt",
        info=info,
    )
    return hkdf.derive(master_seed.encode("utf-8"))


class CryptoEngine:
    def __init__(self, key_path: Path, call_secret_path: Path, master_seed: str = ""):
        self.key_path = key_path
        self.call_secret_path = call_secret_path
        self.master_seed = master_seed.strip()
        self.private_key = self._load_or_create_key()
        self.public_key = self.private_key.public_key()
        self.call_secret = self._load_or_create_call_secret()

    def _load_or_create_key(self) -> Ed25519PrivateKey:
        if self.master_seed:
            seed_bytes = _hkdf_derive(self.master_seed, b"humangate-ed25519-root", 32)
            return Ed25519PrivateKey.from_private_bytes(seed_bytes)
        if self.key_path.exists():
            raw = self.key_path.read_bytes()
            key = serialization.load_pem_private_key(raw, password=None)
            assert isinstance(key, Ed25519PrivateKey)
            return key
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self.key_path.write_bytes(pem)
        return key

    def _load_or_create_call_secret(self) -> bytes:
        if self.master_seed:
            return _hkdf_derive(self.master_seed, b"humangate-call-handshake", 32)
        if self.call_secret_path.exists():
            return bytes.fromhex(self.call_secret_path.read_text(encoding="utf-8").strip())
        secret = secrets.token_bytes(32)
        self.call_secret_path.write_text(secret.hex(), encoding="utf-8")
        return secret

    def public_key_b64(self) -> str:
        raw = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("ascii")

    def key_fingerprint(self) -> str:
        raw = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        h = hashlib.sha256(raw).hexdigest().upper()
        return f"HG-{h[:4]}-{h[4:8]}-{h[8:12]}"

    @staticmethod
    def _canonical_message(seal_core: dict[str, Any]) -> bytes:
        return json.dumps(seal_core, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def sign_content(
        self,
        *,
        kind: str,
        title: str,
        content_bytes: bytes,
        signer_label: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        content_sha256 = hashlib.sha256(content_bytes).hexdigest()
        issued_at = utc_now()
        seal_core = {
            "version": "humangate-ed25519-v1",
            "kind": kind,
            "title": title,
            "content_sha256": content_sha256,
            "byte_length": len(content_bytes),
            "signer_label": signer_label or "Local SoloHost Owner",
            "key_fingerprint": self.key_fingerprint(),
            "issued_at": issued_at,
            "metadata": metadata or {},
        }
        sig = self.private_key.sign(self._canonical_message(seal_core))
        return {
            **seal_core,
            "public_key_b64": self.public_key_b64(),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
        }

    def verify_seal_signature_only(self, seal: dict[str, Any]) -> bool:
        """Verify that a seal's Ed25519 signature matches its embedded public key and metadata."""
        pub_b64 = str(seal.get("public_key_b64") or "")
        sig_b64 = str(seal.get("signature_b64") or "")
        seal_core = {
            "version": seal.get("version"),
            "kind": seal.get("kind"),
            "title": seal.get("title"),
            "content_sha256": str(seal.get("content_sha256") or ""),
            "byte_length": seal.get("byte_length"),
            "signer_label": seal.get("signer_label"),
            "key_fingerprint": seal.get("key_fingerprint"),
            "issued_at": seal.get("issued_at"),
            "metadata": seal.get("metadata") or {},
        }
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            pub.verify(base64.b64decode(sig_b64), self._canonical_message(seal_core))
            return True
        except Exception:
            return False

    def verify_content(self, content_bytes: bytes, seal: dict[str, Any]) -> dict[str, Any]:
        actual_sha = hashlib.sha256(content_bytes).hexdigest()
        expected_sha = str(seal.get("content_sha256") or "")
        pub_b64 = str(seal.get("public_key_b64") or "")
        sig_b64 = str(seal.get("signature_b64") or "")

        seal_core = {
            "version": seal.get("version"),
            "kind": seal.get("kind"),
            "title": seal.get("title"),
            "content_sha256": expected_sha,
            "byte_length": seal.get("byte_length"),
            "signer_label": seal.get("signer_label"),
            "key_fingerprint": seal.get("key_fingerprint"),
            "issued_at": seal.get("issued_at"),
            "metadata": seal.get("metadata") or {},
        }

        sig_valid = False
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            pub.verify(base64.b64decode(sig_b64), self._canonical_message(seal_core))
            sig_valid = True
        except (ValueError, InvalidSignature, Exception):
            sig_valid = False

        if not sig_valid:
            return {
                "verified": False,
                "status": "INVALID_SIGNATURE",
                "headline": "FORGERY DETECTED — Cryptographic Seal Is Invalid",
                "detail": "The Ed25519 signature does not match the public key or the seal metadata was altered.",
                "expected_sha256": expected_sha,
                "actual_sha256": actual_sha,
            }

        if not hmac.compare_digest(actual_sha, expected_sha):
            return {
                "verified": False,
                "status": "TAMPERED_CONTENT",
                "headline": "TAMPERED / ALTERED — Content Does Not Match Human Seal",
                "detail": (
                    "Even a 1-character edit breaks the SHA-256 hash. This text or file has been modified "
                    "after the human signed it."
                ),
                "expected_sha256": expected_sha,
                "actual_sha256": actual_sha,
                "signer_label": seal.get("signer_label"),
                "key_fingerprint": seal.get("key_fingerprint"),
            }

        matches_local_owner = pub_b64 == self.public_key_b64()
        return {
            "verified": True,
            "status": "VERIFIED_HUMAN",
            "headline": "VERIFIED REAL HUMAN — Untampered Cryptographic Seal",
            "detail": (
                f"Signed by {seal.get('signer_label')} ({seal.get('key_fingerprint')}) "
                f"at {seal.get('issued_at')}. Zero bytes modified since signing."
            ),
            "matches_this_device": matches_local_owner,
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
            "signer_label": seal.get("signer_label"),
            "key_fingerprint": seal.get("key_fingerprint"),
            "issued_at": seal.get("issued_at"),
        }

    def _code_for_window(self, owner_id: str, window: int) -> str:
        msg = f"humangate-call:{owner_id}:{self.key_fingerprint()}:{window}".encode("utf-8")
        digest = hmac.new(self.call_secret, msg, hashlib.sha256).digest()
        w1 = CALL_WORDS[digest[0] % len(CALL_WORDS)]
        w2 = CALL_WORDS[digest[1] % len(CALL_WORDS)]
        num = ((digest[2] << 16) | (digest[3] << 8) | digest[4]) % 1_000_000
        return f"{w1}-{num // 1000:03d}-{num % 1000:03d}-{w2}"

    def get_live_call_code(self, owner_id: str = "local_owner", now_ts: float | None = None) -> dict[str, Any]:
        now = time.time() if now_ts is None else now_ts
        step = 60
        window = int(now // step)
        seconds_left = step - int(now % step)
        return {
            "code": self._code_for_window(owner_id, window),
            "seconds_remaining": seconds_left,
            "window_seconds": step,
            "key_fingerprint": self.key_fingerprint(),
            "generated_at": utc_now(),
        }

    def verify_call_code(
        self, candidate: str, owner_id: str = "local_owner", now_ts: float | None = None
    ) -> dict[str, Any]:
        normalized = candidate.strip().upper().replace(" ", "-").replace("·", "-")
        normalized = "-".join(part for part in normalized.split("-") if part)
        now = time.time() if now_ts is None else now_ts
        current_window = int(now // 60)
        for offset, label in ((0, "current 60s window"), (-1, "previous 60s window (clock grace)"), (1, "next 60s window")):
            expected = self._code_for_window(owner_id, current_window + offset)
            if hmac.compare_digest(normalized, expected):
                return {
                    "verified": True,
                    "status": "LIVE_HUMAN_CONFIRMED",
                    "headline": "REAL HUMAN CONFIRMED — Anti-Deepfake Handshake Matched",
                    "detail": f"Matched live cryptographic code for {self.key_fingerprint()} ({label}).",
                    "matched_code": expected,
                }
        return {
            "verified": False,
            "status": "HANDSHAKE_FAILED",
            "headline": "WARNING — Code Did Not Match (Possible Deepfake or Expired Code)",
            "detail": "Do not approve funds or share secrets. Ask the caller to read a fresh code from their Pi Browser.",
            "matched_code": None,
        }
