import re
from flask import request, has_request_context
from flask_login import current_user
from app.extensions import db
from app.models import SecurityLog

# Регулярные выражения используются ТОЛЬКО для аудита и логирования попыток атак.
# Реальная защита обеспечивается параметризацией SQLAlchemy и автоэкранированием Jinja2.
XSS_PATTERNS = re.compile(
    r"(<\s*script|javascript:|on\w+\s*=|<\s*iframe|<\s*svg|<\s*img\b[^>]*onerror)",
    re.IGNORECASE,
)
SQLI_PATTERNS = re.compile(
    r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|\bdrop\s+table\b|--\s*$|\bexec\s*\()",
    re.IGNORECASE,
)


def get_client_ip() -> str:
    if not has_request_context():
        return "127.0.0.1"
    # Используем remote_addr (заголовкам X-Forwarded-For без доверенного прокси верить нельзя)
    return (request.remote_addr or "127.0.0.1")[:45]


def detect_attack_patterns(text: str) -> list[str]:
    """Возвращает список обнаруженных сигнатур атак ('XSS', 'SQLI')."""
    if not text:
        return []
    hits = []
    if XSS_PATTERNS.search(text):
        hits.append("XSS")
    if SQLI_PATTERNS.search(text):
        hits.append("SQLI")
    return hits


def log_event(
    event_type: str,
    severity: str = "INFO",
    details: str | None = None,
    user_id: int | None = None,
    commit: bool = True,
) -> None:
    """Записывает событие безопасности в таблицу security_logs."""
    resolved_user_id = user_id
    endpoint = None
    if has_request_context():
        endpoint = (request.path or "")[:255]
        if resolved_user_id is None and current_user.is_authenticated:
            resolved_user_id = current_user.id

    entry = SecurityLog(
        user_id=resolved_user_id,
        event_type=event_type[:50],
        severity=severity[:15],
        ip_address=get_client_ip(),
        endpoint=endpoint,
        details=(details or "")[:1000] if details else None,
    )
    db.session.add(entry)
    if commit:
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()