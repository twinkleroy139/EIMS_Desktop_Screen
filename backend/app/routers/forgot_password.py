import hashlib
import hmac
import json
import time
import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr
from google.cloud import firestore
from app.config import settings
from app.firebase_client import get_db
from app.security import generate_opaque_token

router = APIRouter(prefix="/api/auth", tags=["3_Forgot_Password"])


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


def _notify_php_relay(event_payload: dict):
    if not settings.php_relay_url:
        return
    raw_body = json.dumps(event_payload, separators=(",", ":")).encode("utf-8")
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


@router.post("/password/forgot")
def forgot_password(req: ForgotPasswordRequest):
    db = get_db()
    email_norm = req.email.strip().lower()
    docs = list(db.collection("users").where("email", "==", email_norm).limit(1).stream())

    # Always return generic message to avoid user enumeration
    generic_response = {
        "ok": True,
        "message": "If that email belongs to an active account, a single-use reset link valid for 30 minutes has been sent.",
    }

    if not docs:
        return generic_response

    user_doc = docs[0]
    raw_token, token_hash = generate_opaque_token()
    expires_at = int(time.time()) + (settings.reset_token_ttl_minutes * 60)

    db.collection("password_reset_tokens").document(token_hash).set({
        "uid": user_doc.id,
        "email": email_norm,
        "used": False,
        "expires_at": expires_at,
        "created_at": firestore.SERVER_TIMESTAMP,
    })

    reset_url = f"{settings.frontend_origin.rstrip('/')}/4_reset_password/index.html?token={raw_token}&email={email_norm}"
    try:
        _notify_php_relay({
            "type": "password_reset",
            "to_email": email_norm,
            "reset_url": reset_url,
            "expires_minutes": settings.reset_token_ttl_minutes,
        })
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to dispatch reset email: {exc}")

    return generic_response