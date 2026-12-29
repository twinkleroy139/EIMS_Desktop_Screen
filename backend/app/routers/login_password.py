from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, EmailStr
from google.cloud import firestore
from app.firebase_client import get_db
from app.security import verify_password, sign_payload

router = APIRouter(prefix="/api/auth", tags=["1_Login_Password"])


class PasswordLoginRequest(BaseModel):
    email: EmailStr
    password: str


@router.post("/login/password")
def login_password(req: PasswordLoginRequest, request: Request):
    db = get_db()
    email_norm = req.email.strip().lower()
    docs = list(db.collection("users").where("email", "==", email_norm).limit(1).stream())
    if not docs:
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    user_doc = docs[0]
    user = user_doc.to_dict()

    if user.get("status") != "active":
        raise HTTPException(status_code=403, detail="Account is inactive or pending activation.")

    if not verify_password(req.password, user.get("password_hash", "")):
        db.collection("audit_logs").add({
            "event": "LOGIN_PASSWORD_FAILED",
            "email": email_norm,
            "ip": request.client.host if request.client else "",
            "created_at": firestore.SERVER_TIMESTAMP,
        })
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    mfa_enabled = bool(user.get("mfa_enabled", False))
    mfa_challenge_token = sign_payload(
        {
            "uid": user_doc.id,
            "email": email_norm,
            "stage": "mfa_required" if mfa_enabled else "mfa_setup_required",
        },
        ttl_seconds=300,
    )

    return {
        "ok": True,
        "email": email_norm,
        "mfa_enabled": mfa_enabled,
        "next_step": "mfa" if mfa_enabled else "mfa_setup",
        "mfa_challenge_token": mfa_challenge_token,
    }