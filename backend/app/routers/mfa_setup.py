from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from google.cloud import firestore
from app.firebase_client import get_db
from app.security import verify_signed_payload, sign_payload
from app.totp_service import (
    create_totp_enrollment,
    verify_totp_code,
    generate_recovery_codes,
    fingerprint_secret,
)

router = APIRouter(prefix="/api/auth", tags=["6_MFA_Setup"])


class MfaInitRequest(BaseModel):
    mfa_setup_token: str


class MfaConfirmRequest(BaseModel):
    mfa_setup_token: str
    code: str


@router.post("/mfa/setup/init")
def mfa_setup_init(req: MfaInitRequest):
    token_data = verify_signed_payload(req.mfa_setup_token)
    if not token_data:
        raise HTTPException(status_code=401, detail="MFA setup session expired.")

    enrollment = create_totp_enrollment(token_data["email"], issuer="EIMS")
    pending_token = sign_payload(
        {
            "uid": token_data["uid"],
            "email": token_data["email"],
            "totp_secret": enrollment["secret"],
            "stage": "mfa_pending_confirm",
        },
        ttl_seconds=600,
    )

    return {
        "ok": True,
        "qr_data_url": enrollment["qr_data_url"],
        "manual_key": enrollment["manual_key"],
        "pending_setup_token": pending_token,
    }


@router.post("/mfa/setup/confirm")
def mfa_setup_confirm(req: MfaConfirmRequest):
    pending = verify_signed_payload(req.mfa_setup_token)
    if not pending or pending.get("stage") != "mfa_pending_confirm":
        raise HTTPException(status_code=401, detail="Authenticator enrollment session expired.")

    secret = pending["totp_secret"]
    if not verify_totp_code(secret, req.code):
        raise HTTPException(status_code=400, detail="Invalid code from authenticator app. Try again.")

    plain_recovery_codes, hashed_recovery_codes = generate_recovery_codes(10)
    db = get_db()
    uid = pending["uid"]
    user_ref = db.collection("users").document(uid)
    user_snap = user_ref.get()
    user = user_snap.to_dict() if user_snap.exists else {}

    user_ref.update({
        "mfa_enabled": True,
        "totp_secret": secret,
        "totp_fingerprint": fingerprint_secret(secret),
        "recovery_codes_hashed": hashed_recovery_codes,
        "mfa_enabled_at": firestore.SERVER_TIMESTAMP,
    })

    session_token = sign_payload(
        {
            "uid": uid,
            "email": pending["email"],
            "role": user.get("role", "employee"),
            "employee_code": user.get("employee_code", ""),
            "sv": int(user.get("session_version", 1)),
        },
        ttl_seconds=86400,
    )

    return {
        "ok": True,
        "message": "Authenticator enabled. Save your 10 recovery codes somewhere safe.",
        "recovery_codes": plain_recovery_codes,
        "session_token": session_token,
    }