from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.routers import (
    login_password,
    login_mfa,
    forgot_password,
    reset_password,
    activate_account,
    mfa_setup,
    register,
)

app = FastAPI(title="EIMS Auth Service", version="1.0.0")

origins = [o.strip() for o in settings.frontend_origin.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health():
    return {"status": "ok", "module": "1_Sign_In"}


app.include_router(login_password.router)
app.include_router(login_mfa.router)
app.include_router(forgot_password.router)
app.include_router(reset_password.router)
app.include_router(activate_account.router)
app.include_router(mfa_setup.router)
app.include_router(register.router)