from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_env: str = "development"
    frontend_origin: str = "*"
    php_relay_url: str = ""
    internal_relay_secret: str = "dev-relay-secret"
    session_signing_secret: str = "dev-session-secret"
    reset_token_ttl_minutes: int = 30
    invite_token_ttl_hours: int = 72
    firebase_service_account_path: str = ""
    firebase_service_account_json: str = ""

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()