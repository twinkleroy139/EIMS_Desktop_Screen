import hashlib
import hmac
import json
import secrets
import time
import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr
from google.cloud import firestore
from app.config import settings
from app.firebase_client import get_db
from app.security import hash_password, validate_password_policy

router = APIRouter(prefix="/api/auth", tags=["7_Register"])


class RegisterStartRequest(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    repeat_password: str
    employee_code: str = ""


class RegisterVerifyRequest(BaseModel):
    email: EmailStr
    code: str


def _send_verification_via_php(payload: dict):
    if not settings.php_relay_url:
        return
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(
        settings.internal_relay_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    with httpx.Client(timeout=8.0) as client:
        client.post(
            settings.php_relay_url,
            content=raw_body,
            headers={
                "Content-Type": "application/json",
                "X-EIMS-Signature": sig,
            },
        )


@router.post("/register/start")
def register_start(req: RegisterStartRequest):
    if req.password != req.repeat_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")

    policy = validate_password_policy(req.password, None)
    if not policy["valid"]:
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 12 characters and not a common password.",
        )

    db = get_db()
    email_norm = req.email.strip().lower()
    existing = list(db.collection("users").where("email", "==", email_norm).limit(1).stream())
    if existing:
        existing_data = existing[0].to_dict()
        if existing_data.get("status") == "active" and existing_data.get("email_verified"):
            raise HTTPException(status_code=409, detail="An account with this email already exists. Please sign in.")

    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    code_hash = hashlib.sha256(f"{email_norm}:{otp_code}".encode("utf-8")).hexdigest()
    expires_at = int(time.time()) + 900  # 15 minutes
    uid = existing[0].id if existing else f"usr-{secrets.token_hex(4)}"
    emp_code = req.employee_code.strip().upper() or f"EMP-{secrets.randbelow(8999) + 1000}"

    db.collection("users").document(uid).set(
        {
            "email": email_norm,
            "full_name": req.full_name.strip(),
            "employee_code": emp_code,
            "role": "employee",
            "status": "pending_verification",
            "email_verified": False,
            "password_hash": hash_password(req.password),
            "password_history": [],
            "session_version": 1,
            "mfa_enabled": False,
            "created_at": firestore.SERVER_TIMESTAMP,
        },
        merge=True,
    )

    db.collection("email_verifications").document(email_norm).set(
        {
            "uid": uid,
            "email": email_norm,
            "code_hash": code_hash,
            "expires_at": expires_at,
            "verified": False,
            "updated_at": firestore.SERVER_TIMESTAMP,
        }
    )

    if settings.php_relay_url and not any(
        host in settings.php_relay_url for host in ("localhost", "127.0.0.1")
    ):
        try:
            _send_verification_via_php(
                {
                    "type": "email_verification",
                    "to_email": email_norm,
                    "otp_code": otp_code,
                    "expires_minutes": 15,
                }
            )
        except Exception as exc:
            print(f"[WARN] Verification email relay skipped/failed: {exc}")

    return {
        "ok": True,
        "email": email_norm,
        "message": "Verification code sent to your email. Enter the 6-digit code to activate sign in.",
    }


@router.post("/register/verify")
def register_verify(req: RegisterVerifyRequest):
    db = get_db()
    email_norm = req.email.strip().lower()
    cleaned_code = "".join(ch for ch in req.code if ch.isdigit())
    if len(cleaned_code) != 6:
        raise HTTPException(status_code=400, detail="Enter a valid 6-digit verification code.")

    ver_ref = db.collection("email_verifications").document(email_norm)
    snap = ver_ref.get()
    if not snap.exists:
        raise HTTPException(status_code=400, detail="No pending verification found for this email.")

    rec = snap.to_dict()
    if rec.get("verified"):
        raise HTTPException(status_code=400, detail="Email is already verified. You can sign in now.")
    if int(rec.get("expires_at", 0)) < int(time.time()):
        raise HTTPException(status_code=400, detail="Verification code expired. Register again to get a new code.")

    expected_hash = hashlib.sha256(f"{email_norm}:{cleaned_code}".encode("utf-8")).hexdigest()
    if not hmac.compare_digest(rec.get("code_hash", ""), expected_hash):
        raise HTTPException(status_code=400, detail="Invalid 6-digit verification code.")

    uid = rec["uid"]
    ver_ref.update({"verified": True, "verified_at": firestore.SERVER_TIMESTAMP})
    db.collection("users").document(uid).update(
        {
            "email_verified": True,
            "status": "active",
            "verified_at": firestore.SERVER_TIMESTAMP,
        }
    )

    return {
        "ok": True,
        "message": "Email verified! Your account is active—proceeding to Sign in.",
    }