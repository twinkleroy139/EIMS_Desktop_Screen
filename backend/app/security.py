import base64
import hashlib
import hmac
import json
import secrets
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from app.config import settings

ph = PasswordHasher()

COMMON_PASSWORDS = {
    "password", "password123", "password1234", "admin123", "admin123456",
    "qwerty123456", "letmein123", "welcome123", "changeme123", "123456789012",
}


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    if not password_hash:
        return False
    try:
        return ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def validate_password_policy(password: str, password_history: list[str] | None = None) -> dict:
    min_len = len(password) >= 12
    not_common = password.lower() not in COMMON_PASSWORDS and "password" not in password.lower()
    different_from_last_5 = True
    if password_history:
        for old_hash in password_history[-5:]:
            if verify_password(password, old_hash):
                different_from_last_5 = False
                break
    return {
        "min_length": min_len,
        "not_common": not_common,
        "different_from_last_5": different_from_last_5,
        "valid": min_len and not_common and different_from_last_5,
    }


def generate_opaque_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, digest


def sign_payload(payload: dict, ttl_seconds: int) -> str:
    body = {**payload, "exp": int(time.time()) + ttl_seconds}
    raw_json = json.dumps(body, separators=(",", ":")).encode("utf-8")
    b64_body = base64.urlsafe_b64encode(raw_json).decode("utf-8").rstrip("=")
    sig = hmac.new(
        settings.session_signing_secret.encode("utf-8"),
        b64_body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{b64_body}.{sig}"


def verify_signed_payload(token: str) -> dict | None:
    try:
        b64_body, sig = token.split(".", 1)
        expected_sig = hmac.new(
            settings.session_signing_secret.encode("utf-8"),
            b64_body.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64_body + "=" * (-len(b64_body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None