import hashlib
import time
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr
from google.cloud import firestore
from app.firebase_client import get_db
from app.security import hash_password, validate_password_policy

router = APIRouter(prefix="/api/auth", tags=["4_Reset_Password"])


class ResetPasswordRequest(BaseModel):
    token: str
    email: EmailStr
    new_password: str
    repeat_password: str


@router.post("/password/reset")
def reset_password(req: ResetPasswordRequest):
    if req.new_password != req.repeat_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")

    db = get_db()
    email_norm = req.email.strip().lower()
    token_hash = hashlib.sha256(req.token.strip().encode("utf-8")).hexdigest()
    token_ref = db.collection("password_reset_tokens").document(token_hash)
    token_snap = token_ref.get()

    if not token_snap.exists:
        raise HTTPException(status_code=400, detail="Invalid or expired reset link.")

    token_data = token_snap.to_dict()
    if token_data.get("used"):
        raise HTTPException(status_code=400, detail="This reset link has already been used.")
    if int(token_data.get("expires_at", 0)) < int(time.time()):
        raise HTTPException(status_code=400, detail="This reset link has expired after 30 minutes.")
    if token_data.get("email") != email_norm:
        raise HTTPException(status_code=400, detail="Email does not match reset request.")

    uid = token_data["uid"]
    user_ref = db.collection("users").document(uid)
    user_snap = user_ref.get()
    if not user_snap.exists:
        raise HTTPException(status_code=404, detail="User account not found.")

    user = user_snap.to_dict()
    history = list(user.get("password_history", []))
    if user.get("password_hash"):
        history.append(user["password_hash"])

    policy = validate_password_policy(req.new_password, history)
    if not policy["valid"]:
        raise HTTPException(status_code=400, detail="Password does not meet security policy requirements.")

    new_hash = hash_password(req.new_password)
    updated_history = (history + [new_hash])[-5:]
    new_session_version = int(user.get("session_version", 1)) + 1

    # Single-use mark + password update + sign out everywhere else (bump session_version)
    token_ref.update({"used": True, "used_at": firestore.SERVER_TIMESTAMP})
    user_ref.update({
        "password_hash": new_hash,
        "password_history": updated_history,
        "session_version": new_session_version,
        "password_updated_at": firestore.SERVER_TIMESTAMP,
    })

    return {
        "ok": True,
        "message": "Password updated. You have been signed out everywhere else.",
        "policy": policy,
    }