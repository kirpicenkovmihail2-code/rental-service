import hashlib
import hmac
import re
import secrets
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _get_fernet() -> Fernet:
    key = current_app.config.get("FERNET_KEY", "")
    if not key:
        raise RuntimeError(
            "Не задан FERNET_KEY в файле .env. Сгенерируйте ключ командой Fernet.generate_key()."
        )
    try:
        return Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise RuntimeError("Некорректный формат FERNET_KEY в файле .env.") from exc


def encrypt_text(value: str) -> str:
    """Симметричное шифрование строки (Fernet: AES-128-CBC + HMAC-SHA256)."""
    if value is None:
        raise ValueError("Нельзя зашифровать пустое значение None.")
    token = _get_fernet().encrypt(str(value).encode("utf-8"))
    return token.decode("utf-8")


def decrypt_text(ciphertext: str) -> str:
    """Расшифровка строки из БД."""
    if not ciphertext:
        return ""
    try:
        plain = _get_fernet().decrypt(ciphertext.encode("utf-8"))
        return plain.decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError(
            "Ошибка расшифровки: неверный FERNET_KEY или данные повреждены."
        ) from exc


def normalize_card_number(raw: str) -> str:
    """Оставляет только цифры номера карты."""
    return re.sub(r"[\s\-]+", "", raw or "")


def luhn_check(card_digits: str) -> bool:
    """Проверка контрольной цифры номера карты по алгоритму Луна."""
    if not card_digits.isdigit() or len(card_digits) != 16:
        return False
    total = 0
    for idx, ch in enumerate(reversed(card_digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def detect_card_brand(card_digits: str) -> str:
    if card_digits.startswith(("2200", "2201", "2202", "2203", "2204")):
        return "Mir"
    if card_digits.startswith("4"):
        return "Visa"
    if card_digits.startswith(("51", "52", "53", "54", "55")):
        return "Mastercard"
    return "Bank Card"


def mask_card_number(card_digits: str) -> str:
    return f"**** {card_digits[-4:]}"


def generate_payment_token() -> str:
    """Имитация токенизации платёжного шлюза (CSPRNG)."""
    return f"tok_{secrets.token_urlsafe(32)}"


def compute_card_fingerprint(user_id: int, card_digits: str) -> str:
    """HMAC-SHA256 от связки user_id:PAN для поиска дубликатов без хранения PAN."""
    hmac_key = current_app.config.get("TOKEN_HMAC_KEY", "")
    if not hmac_key:
        raise RuntimeError("Не задан TOKEN_HMAC_KEY в файле .env.")
    payload = f"{user_id}:{card_digits}".encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def hash_session_token(raw_token: str) -> str:
    """SHA-256 от токена сессии для безопасного хранения в user_sessions."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()