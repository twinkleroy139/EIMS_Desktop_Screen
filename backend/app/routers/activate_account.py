import hashlib
import time
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr
from google.cloud import firestore
from app.firebase_client import get_db
from app.security import hash_password, validate_password_policy, sign_payload

router = APIRouter(prefix="/api/auth", tags=["5_Activate_Account"])


class ActivateAccountRequest(BaseModel):
    invite_token: str
    email: EmailStr
    password: str
    repeat_password: str


@router.get("/activate/info")
def activate_info(invite_token: str):
    db = get_db()
    token_hash = hashlib.sha256(invite_token.strip().encode("utf-8")).hexdigest()
    snap = db.collection("account_invites").document(token_hash).get()
    if not snap.exists:
        raise HTTPException(status_code=400, detail="Invalid invitation token.")

    inv = snap.to_dict()
    if inv.get("used"):
        raise HTTPException(status_code=400, detail="Invitation has already been activated.")
    if int(inv.get("expires_at", 0)) < int(time.time()):
        raise HTTPException(status_code=400, detail="Invitation has expired.")

    return {
        "ok": True,
        "first_name": inv.get("first_name", "Employee"),
        "inviter_name": inv.get("inviter_name", "An administrator"),
        "email": inv.get("email", ""),
    }


@router.post("/activate/complete")
def activate_complete(req: ActivateAccountRequest):
    if req.password != req.repeat_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")

    policy = validate_password_policy(req.password, None)
    if not policy["valid"]:
        raise HTTPException(status_code=400, detail="Password must be at least 12 characters and not a common password.")

    db = get_db()
    token_hash = hashlib.sha256(req.invite_token.strip().encode("utf-8")).hexdigest()
    inv_ref = db.collection("account_invites").document(token_hash)
    inv_snap = inv_ref.get()
    if not inv_snap.exists:
        raise HTTPException(status_code=400, detail="Invalid invitation token.")

    inv = inv_snap.to_dict()
    email_norm = req.email.strip().lower()
    if inv.get("used") or int(inv.get("expires_at", 0)) < int(time.time()) or inv.get("email") != email_norm:
        raise HTTPException(status_code=400, detail="Invitation is invalid, expired, or email mismatch.")

    uid = inv["uid"]
    pw_hash = hash_password(req.password)

    inv_ref.update({"used": True, "activated_at": firestore.SERVER_TIMESTAMP})
    db.collection("users").document(uid).update({
        "status": "active",
        "password_hash": pw_hash,
        "password_history": [pw_hash],
        "activated_at": firestore.SERVER_TIMESTAMP,
    })

    setup_token = sign_payload(
        {"uid": uid, "email": email_norm, "stage": "mfa_setup_required"},
        ttl_seconds=900,
    )

    return {
        "ok": True,
        "message": "Account activated. Continue to authenticator setup.",
        "mfa_setup_token": setup_token,
    }