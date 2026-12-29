import base64
import hashlib
import io
import secrets
import pyotp
import qrcode
from app.security import hash_password, verify_password


def create_totp_enrollment(email: str, issuer: str = "EIMS") -> dict:
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)

    qr = qrcode.QRCode(version=1, box_size=5, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0b5573", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_data_url = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("utf-8")

    grouped_key = " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
    return {
        "secret": secret,
        "manual_key": grouped_key,
        "otpauth_uri": uri,
        "qr_data_url": qr_data_url,
    }


def verify_totp_code(secret: str, code: str) -> bool:
    cleaned = "".join(ch for ch in code if ch.isdigit())
    if len(cleaned) != 6 or not secret:
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(cleaned, valid_window=1))


def generate_recovery_codes(count: int = 10) -> tuple[list[str], list[str]]:
    plain_codes: list[str] = []
    hashed_codes: list[str] = []
    for _ in range(count):
        part1 = secrets.token_hex(2).upper()
        part2 = secrets.token_hex(2).upper()
        code = f"{part1}-{part2}"
        plain_codes.append(code)
        hashed_codes.append(hash_password(code.replace("-", "")))
    return plain_codes, hashed_codes


def verify_and_consume_recovery_code(code: str, hashed_codes: list[str]) -> tuple[bool, list[str]]:
    normalized = "".join(ch for ch in code if ch.isalnum()).upper()
    remaining: list[str] = []
    matched = False
    for h in hashed_codes:
        if not matched and verify_password(normalized, h):
            matched = True
        else:
            remaining.append(h)
    return matched, remaining


def fingerprint_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]