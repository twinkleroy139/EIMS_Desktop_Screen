from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from google.cloud import firestore
from app.firebase_client import get_db
from app.security import verify_signed_payload, sign_payload
from app.totp_service import verify_totp_code, verify_and_consume_recovery_code

router = APIRouter(prefix="/api/auth", tags=["2_Login_MFA"])


class MfaVerifyRequest(BaseModel):
    mfa_challenge_token: str
    code: str
    use_recovery_code: bool = False


@router.post("/login/mfa")
def login_mfa(req: MfaVerifyRequest, request: Request):
    challenge = verify_signed_payload(req.mfa_challenge_token)
    if not challenge or challenge.get("stage") != "mfa_required":
        raise HTTPException(status_code=401, detail="MFA challenge expired. Please sign in again.")

    db = get_db()
    uid = challenge["uid"]
    user_ref = db.collection("users").document(uid)
    snap = user_ref.get()
    if not snap.exists:
        raise HTTPException(status_code=404, detail="User account not found.")

    user = snap.to_dict()
    verified = False

    if req.use_recovery_code:
        hashed_codes = user.get("recovery_codes_hashed", [])
        ok, remaining = verify_and_consume_recovery_code(req.code, hashed_codes)
        if ok:
            user_ref.update({"recovery_codes_hashed": remaining})
            verified = True
    else:
        verified = verify_totp_code(user.get("totp_secret", ""), req.code)

    if not verified:
        db.collection("audit_logs").add({
            "event": "LOGIN_MFA_FAILED",
            "uid": uid,
            "email": user.get("email"),
            "ip": request.client.host if request.client else "",
            "created_at": firestore.SERVER_TIMESTAMP,
        })
        raise HTTPException(status_code=401, detail="Invalid authenticator or recovery code.")

    session_version = int(user.get("session_version", 1))
    session_token = sign_payload(
        {
            "uid": uid,
            "email": user.get("email"),
            "role": user.get("role", "employee"),
            "employee_code": user.get("employee_code", ""),
            "sv": session_version,
        },
        ttl_seconds=86400,
    )

    user_ref.update({"last_login_at": firestore.SERVER_TIMESTAMP})
    db.collection("audit_logs").add({
        "event": "LOGIN_SUCCESS",
        "uid": uid,
        "email": user.get("email"),
        "ip": request.client.host if request.client else "",
        "created_at": firestore.SERVER_TIMESTAMP,
    })

    return {
        "ok": True,
        "session_token": session_token,
        "user": {
            "uid": uid,
            "email": user.get("email"),
            "full_name": user.get("full_name", ""),
            "role": user.get("role", "employee"),
            "employee_code": user.get("employee_code", ""),
        },
    }