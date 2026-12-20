import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-change-me-in-env")
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg2://postgres:postgres@localhost:5432/rental_db",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Ключи для шифрования ПДн (Fernet) и HMAC-отпечатков платёжных токенов
    FERNET_KEY = os.getenv("FERNET_KEY", "")
    TOKEN_HMAC_KEY = os.getenv("TOKEN_HMAC_KEY", "")

    # Настройки безопасности cookies и сессий
    SESSION_COOKIE_NAME = "rental_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "False").lower() == "true"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)

    # Защита HTML-форм от CSRF-атак
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Ограничение частоты запросов (Rate Limiting)
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True