import re
from datetime import datetime, timezone
from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import or_
from app.extensions import bcrypt, db, limiter
from app.models import PaymentCard, SecurityLog, Tariff, Trip, User, UserSession, Vehicle
from app.security import (
    compute_card_fingerprint,
    decrypt_text,
    detect_attack_patterns,
    detect_card_brand,
    encrypt_text,
    generate_payment_token,
    log_event,
    luhn_check,
    mask_card_number,
    normalize_card_number,
)

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

NAME_RE = re.compile(r"^[А-Яа-яЁёA-Za-z\s\-]{3,120}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[0-9\s\-\(\)]{10,20}$")
DOC_RE = re.compile(r"^[0-9A-Za-zА-Яа-яЁё\s\-]{5,30}$")


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="api-bearer-v1")


def _issue_token(user: User) -> str:
    return _serializer().dumps({"uid": user.id, "role": user.role})


def _get_api_user(allow_cookie: bool = False) -> User | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        raw = auth_header[7:].strip()
        try:
            data = _serializer().loads(raw, max_age=7200)
            user = db.session.get(User, int(data.get("uid", 0)))
            if user and user.is_active:
                return user
        except (BadSignature, SignatureExpired, ValueError, TypeError):
            return None
        return None
    if allow_cookie and current_user.is_authenticated and current_user.is_active:
        return current_user
    return None


def _validate_user_payload(data: dict, require_password: bool = True) -> tuple[dict, dict]:
    errors = {}
    cleaned = {}

    full_name = data.get("full_name")
    if not isinstance(full_name, str) or not NAME_RE.match(full_name.strip()):
        errors["full_name"] = "Строка из букв, пробелов и дефиса (3–120 символов)."
    else:
        cleaned["full_name"] = full_name.strip()

    email = data.get("email")
    if not isinstance(email, str) or not EMAIL_RE.match(email.strip()) or len(email.strip()) > 255:
        errors["email"] = "Требуется корректный email."
    else:
        cleaned["email"] = email.strip().lower()

    phone = data.get("phone")
    if not isinstance(phone, str) or not PHONE_RE.match(phone.strip()):
        errors["phone"] = "Некорректный формат телефона."
    else:
        digits = re.sub(r"\D", "", phone)
        if not (10 <= len(digits) <= 15):
            errors["phone"] = "Телефон должен содержать от 10 до 15 цифр."
        else:
            cleaned["phone"] = phone.strip()

    driver_doc = data.get("driver_doc")
    if not isinstance(driver_doc, str) or not DOC_RE.match(driver_doc.strip()):
        errors["driver_doc"] = "Некорректный формат документа."
    elif len(re.sub(r"\D", "", driver_doc)) < 5:
        errors["driver_doc"] = "Документ должен содержать минимум 5 цифр."
    else:
        cleaned["driver_doc"] = driver_doc.strip()

    password = data.get("password")
    if require_password or (password is not None and password != ""):
        if (
            not isinstance(password, str)
            or len(password) < 8
            or not re.search(r"[A-Za-zА-Яа-яЁё]", password)
            or not re.search(r"\d", password)
        ):
            errors["password"] = "Строка от 8 символов: минимум 1 буква и 1 цифра."
        else:
            cleaned["password"] = password

    return cleaned, errors


@api_bp.route("/health")
@limiter.limit("30 per minute")
def health():
    return jsonify({"status": "ok", "service": "scooter-bike-rental"})


@api_bp.route("/tariffs")
@limiter.limit("20 per minute")
def tariffs():
    items = db.session.scalars(
        db.select(Tariff).filter_by(is_active=True).order_by(Tariff.id)
    ).all()
    return jsonify(
        [
            {
                "id": t.id,
                "name": t.name,
                "vehicle_type": t.vehicle_type,
                "unlock_fee": float(t.unlock_fee),
                "price_per_minute": float(t.price_per_minute),
                "deposit_amount": float(t.deposit_amount),
            }
            for t in items
        ]
    )


@api_bp.route("/vehicles")
@limiter.limit("20 per minute")
def vehicles():
    vehicle_type = request.args.get("type", "").strip()
    status = request.args.get("status", "").strip()
    search_q = request.args.get("q", "").strip()[:100]

    if search_q:
        hits = detect_attack_patterns(search_q)
        if hits:
            log_event(
                f"{hits[0]}_ATTEMPT",
                severity="WARNING",
                details=f"Подозрительный API-запрос ({', '.join(hits)}): {search_q}",
            )

    stmt = db.select(Vehicle)
    if vehicle_type in ("scooter", "bike"):
        stmt = stmt.filter_by(vehicle_type=vehicle_type)
    if status in (
        Vehicle.STATUS_AVAILABLE,
        Vehicle.STATUS_BOOKED,
        Vehicle.STATUS_IN_USE,
        Vehicle.STATUS_MAINTENANCE,
    ):
        stmt = stmt.filter_by(status=status)
    if search_q:
        pattern = f"%{search_q}%"
        stmt = stmt.filter(
            or_(
                Vehicle.code.ilike(pattern),
                Vehicle.model.ilike(pattern),
                Vehicle.station_name.ilike(pattern),
            )
        )

    items = db.session.scalars(stmt.order_by(Vehicle.id).limit(50)).all()
    return jsonify(
        [
            {
                "id": v.id,
                "code": v.code,
                "vehicle_type": v.vehicle_type,
                "model": v.model,
                "battery_pct": v.battery_pct,
                "station_name": v.station_name,
                "status": v.status,
                "tariff_id": v.tariff_id,
            }
            for v in items
        ]
    )


@api_bp.route("/auth/register", methods=["POST"])
@limiter.limit("10 per minute")
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Ожидается корректный JSON-объект"}), 400

    cleaned, errors = _validate_user_payload(data, require_password=True)
    if errors:
        return jsonify({"error": "Validation failed", "fields": errors}), 400

    if db.session.scalar(db.select(User).filter_by(email=cleaned["email"])):
        return jsonify({"error": "Пользователь с таким email уже существует"}), 409

    user = User(
        email=cleaned["email"],
        full_name_enc=encrypt_text(cleaned["full_name"]),
        phone_enc=encrypt_text(cleaned["phone"]),
        driver_doc_enc=encrypt_text(cleaned["driver_doc"]),
        password_hash=bcrypt.generate_password_hash(cleaned["password"]).decode("utf-8"),
        role=User.ROLE_CLIENT,
        is_active=True,
    )
    db.session.add(user)
    db.session.commit()

    log_event(
        "USER_REGISTERED",
        severity="INFO",
        details=f"Регистрация через API: {user.email}",
        user_id=user.id,
    )
    return jsonify({"id": user.id, "email": user.email, "role": user.role}), 201


@api_bp.route("/auth/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Ожидается корректный JSON-объект"}), 400

    email = data.get("email")
    password = data.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({"error": "email и password должны быть строками"}), 400

    email = email.strip().lower()
    user = db.session.scalar(db.select(User).filter_by(email=email))
    if not user or not bcrypt.check_password_hash(user.password_hash, password):
        log_event(
            "LOGIN_FAIL",
            severity="WARNING",
            details=f"Неудачный вход через API: {email}",
            user_id=user.id if user else None,
        )
        return jsonify({"error": "Неверный email или пароль"}), 401

    if not user.is_active:
        return jsonify({"error": "Аккаунт заблокирован"}), 403

    token = _issue_token(user)
    log_event(
        "LOGIN_OK",
        severity="INFO",
        details=f"Успешный вход через API ({user.role}): {email}",
        user_id=user.id,
    )
    return jsonify(
        {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 7200,
            "user": {"id": user.id, "email": user.email, "role": user.role},
        }
    )


@api_bp.route("/me/cards", methods=["GET", "POST"])
@limiter.limit("15 per minute")
def my_cards():
    if request.method == "GET":
        user = _get_api_user(allow_cookie=True)
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        cards = db.session.scalars(
            db.select(PaymentCard).filter_by(user_id=user.id)
        ).all()
        return jsonify([c.to_safe_dict() for c in cards])

    user = _get_api_user(allow_cookie=False)
    if not user:
        return jsonify({"error": "Bearer token required"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Ожидается JSON-объект"}), 400

    card_number = data.get("card_number")
    exp = data.get("exp_month_year")
    cvv = data.get("cvv")
    if not isinstance(card_number, str) or not isinstance(exp, str) or not isinstance(cvv, str):
        return jsonify({"error": "card_number, exp_month_year и cvv должны быть строками"}), 400

    digits = normalize_card_number(card_number)
    if not luhn_check(digits):
        return jsonify({"error": "Некорректный номер карты (проверка Луна)"}), 400
    if not re.match(r"^(0[1-9]|1[0-2])/\d{2}$", exp.strip()):
        return jsonify({"error": "Формат срока действия: MM/YY"}), 400
    mm, yy = exp.strip().split("/")
    now = datetime.now(timezone.utc)
    if (2000 + int(yy), int(mm)) < (now.year, now.month):
        return jsonify({"error": "Срок действия карты истёк"}), 400
    if not re.match(r"^\d{3,4}$", cvv.strip()):
        return jsonify({"error": "CVV должен содержать 3 или 4 цифры"}), 400

    fp = compute_card_fingerprint(user.id, digits)
    if db.session.scalar(db.select(PaymentCard).filter_by(token_fingerprint=fp)):
        return jsonify({"error": "Эта карта уже привязана"}), 409

    card = PaymentCard(
        user_id=user.id,
        card_mask=mask_card_number(digits),
        card_brand=detect_card_brand(digits),
        exp_month_year=exp.strip(),
        encrypted_token=encrypt_text(generate_payment_token()),
        token_fingerprint=fp,
        is_default=bool(data.get("is_default", True)),
    )
    db.session.add(card)
    db.session.commit()

    log_event(
        "CARD_BOUND",
        severity="INFO",
        details=f"Привязана карта {card.card_brand} {card.card_mask} через API",
        user_id=user.id,
    )
    return jsonify(card.to_safe_dict()), 201


@api_bp.route("/me/trips", methods=["GET", "POST"])
@limiter.limit("20 per minute")
def my_trips():
    if request.method == "GET":
        user = _get_api_user(allow_cookie=True)
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        trips = db.session.scalars(
            db.select(Trip)
            .filter_by(user_id=user.id)
            .order_by(Trip.created_at.desc())
            .limit(50)
        ).all()
        return jsonify(
            [
                {
                    "id": t.id,
                    "vehicle_code": t.vehicle.code,
                    "status": t.status,
                    "duration_minutes": t.duration_minutes,
                    "distance_km": float(t.distance_km),
                    "total_cost": float(t.total_cost),
                    "comment": t.comment,
                    "created_at": t.created_at.isoformat(),
                }
                for t in trips
            ]
        )

    user = _get_api_user(allow_cookie=False)
    if not user:
        return jsonify({"error": "Bearer token required"}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Ожидается JSON-объект"}), 400

    vehicle_id = data.get("vehicle_id")
    card_id = data.get("payment_card_id")
    comment = data.get("comment", "")
    if type(vehicle_id) is not int or type(card_id) is not int:
        return jsonify({"error": "vehicle_id и payment_card_id должны быть целыми числами"}), 400
    if not isinstance(comment, str) or len(comment) > 500:
        return jsonify({"error": "comment должен быть строкой до 500 символов"}), 400

    vehicle = db.session.scalar(
        db.select(Vehicle).filter_by(id=vehicle_id).with_for_update()
    )
    if not vehicle or vehicle.status != Vehicle.STATUS_AVAILABLE:
        db.session.rollback()
        return jsonify({"error": "Транспорт недоступен"}), 409

    card = db.session.get(PaymentCard, card_id)
    if not card or card.user_id != user.id:
        db.session.rollback()
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"API подмена payment_card_id={card_id}",
            user_id=user.id,
        )
        return jsonify({"error": "Карта не найдена или принадлежит другому пользователю"}), 403

    hits = detect_attack_patterns(comment)
    if hits:
        log_event(
            f"{hits[0]}_ATTEMPT",
            severity="WARNING",
            details=f"Подозрительный API-комментарий ({', '.join(hits)}): {comment}",
            user_id=user.id,
            commit=False,
        )

    trip = Trip(
        user_id=user.id,
        vehicle_id=vehicle.id,
        tariff_id=vehicle.tariff_id,
        payment_card_id=card.id,
        status=Trip.STATUS_BOOKED,
        comment=comment.strip() or None,
    )
    vehicle.status = Vehicle.STATUS_BOOKED
    db.session.add(trip)
    db.session.commit()
    log_event(
        "TRIP_BOOKED",
        severity="INFO",
        details=f"API бронирование ТС {vehicle.code}, trip_id={trip.id}",
        user_id=user.id,
    )
    return jsonify({"id": trip.id, "vehicle_code": vehicle.code, "status": trip.status}), 201


@api_bp.route("/me/trips/<int:trip_id>", methods=["DELETE"])
@limiter.limit("20 per minute")
def cancel_trip_api(trip_id):
    user = _get_api_user(allow_cookie=False)
    if not user:
        return jsonify({"error": "Bearer token required"}), 401

    trip = db.session.get(Trip, trip_id)
    if not trip:
        return jsonify({"error": "Поездка не найдена"}), 404
    if trip.user_id != user.id and not user.is_admin:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"API попытка отменить чужую поездку id={trip_id}",
            user_id=user.id,
        )
        return jsonify({"error": "Forbidden"}), 403
    if trip.status != Trip.STATUS_BOOKED:
        return jsonify({"error": "Отменить можно только бронь (booked)"}), 409

    trip.status = Trip.STATUS_CANCELLED
    trip.vehicle.status = Vehicle.STATUS_AVAILABLE
    db.session.commit()
    return jsonify({"id": trip.id, "status": trip.status})


@api_bp.route("/admin/users", methods=["GET", "POST"])
@limiter.limit("20 per minute")
def admin_users():
    if request.method == "GET":
        user = _get_api_user(allow_cookie=True)
        if not user:
            return jsonify({"error": "Authentication required"}), 401
        if not user.is_admin:
            log_event(
                "ACCESS_DENIED",
                severity="WARNING",
                details=f"Доступ к /api/v1/admin/users с ролью '{user.role}'",
                user_id=user.id,
            )
            return jsonify({"error": "Forbidden"}), 403
        items = db.session.scalars(db.select(User).order_by(User.id.desc()).limit(50)).all()
        return jsonify(
            [
                {
                    "id": u.id,
                    "email": u.email,
                    "full_name": decrypt_text(u.full_name_enc),
                    "role": u.role,
                    "is_active": u.is_active,
                    "created_at": u.created_at.isoformat(),
                }
                for u in items
            ]
        )

    user = _get_api_user(allow_cookie=False)
    if not user:
        return jsonify({"error": "Bearer token required"}), 401
    if not user.is_admin:
        return jsonify({"error": "Forbidden"}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Ожидается JSON-объект"}), 400
    cleaned, errors = _validate_user_payload(data, require_password=True)
    role = data.get("role", User.ROLE_CLIENT)
    if role not in User.VALID_ROLES:
        errors["role"] = f"Допустимые роли: {', '.join(User.VALID_ROLES)}"
    if errors:
        return jsonify({"error": "Validation failed", "fields": errors}), 400

    if db.session.scalar(db.select(User).filter_by(email=cleaned["email"])):
        return jsonify({"error": "Email уже используется"}), 409

    created = User(
        email=cleaned["email"],
        full_name_enc=encrypt_text(cleaned["full_name"]),
        phone_enc=encrypt_text(cleaned["phone"]),
        driver_doc_enc=encrypt_text(cleaned["driver_doc"]),
        password_hash=bcrypt.generate_password_hash(cleaned["password"]).decode("utf-8"),
        role=role,
        is_active=bool(data.get("is_active", True)),
    )
    db.session.add(created)
    db.session.commit()
    log_event(
        "ADMIN_USER_CREATED",
        severity="INFO",
        details=f"API: создан пользователь id={created.id} ({created.email})",
        user_id=user.id,
    )
    return jsonify({"id": created.id, "email": created.email, "role": created.role}), 201


@api_bp.route("/admin/users/<int:target_id>", methods=["PATCH"])
@limiter.limit("20 per minute")
def admin_update_user(target_id):
    user = _get_api_user(allow_cookie=False)
    if not user:
        return jsonify({"error": "Bearer token required"}), 401
    if not user.is_admin:
        return jsonify({"error": "Forbidden"}), 403

    target = db.session.get(User, target_id)
    if not target:
        return jsonify({"error": "Пользователь не найден"}), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Ожидается JSON-объект"}), 400

    changed = []
    if "full_name" in data:
        val = data["full_name"]
        if not isinstance(val, str) or not NAME_RE.match(val.strip()):
            return jsonify({"error": "Некорректное ФИО"}), 400
        target.full_name_enc = encrypt_text(val.strip())
        changed.append("full_name")

    if "role" in data:
        if data["role"] not in User.VALID_ROLES:
            return jsonify({"error": "Некорректная роль"}), 400
        target.role = data["role"]
        changed.append("role")

    if "is_active" in data:
        if type(data["is_active"]) is not bool:
            return jsonify({"error": "is_active должен быть boolean"}), 400
        target.is_active = data["is_active"]
        changed.append("is_active")

    if "new_password" in data:
        pwd = data["new_password"]
        if (
            not isinstance(pwd, str)
            or len(pwd) < 8
            or not re.search(r"[A-Za-zА-Яа-яЁё]", pwd)
            or not re.search(r"\d", pwd)
        ):
            return jsonify({"error": "Пароль от 8 символов (буквы и цифры)"}), 400
        target.password_hash = bcrypt.generate_password_hash(pwd).decode("utf-8")
        for sess in db.session.scalars(
            db.select(UserSession).filter_by(user_id=target.id, is_revoked=False)
        ).all():
            sess.is_revoked = True
        changed.append("password")

    db.session.commit()
    log_event(
        "ADMIN_USER_UPDATED",
        severity="WARNING" if "password" in changed else "INFO",
        details=f"API: обновлён user_id={target.id}, поля: {', '.join(changed)}",
        user_id=user.id,
    )
    return jsonify({"id": target.id, "updated": changed})


@api_bp.route("/admin/logs")
@limiter.limit("20 per minute")
def admin_logs():
    user = _get_api_user(allow_cookie=True)
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    if not user.is_admin:
        log_event(
            "ACCESS_DENIED",
            severity="WARNING",
            details=f"Попытка доступа к /api/v1/admin/logs с ролью '{user.role}'",
            user_id=user.id,
        )
        return jsonify({"error": "Forbidden"}), 403

    items = db.session.scalars(
        db.select(SecurityLog).order_by(SecurityLog.created_at.desc()).limit(50)
    ).all()
    return jsonify(
        [
            {
                "id": entry.id,
                "event_type": entry.event_type,
                "severity": entry.severity,
                "ip_address": entry.ip_address,
                "endpoint": entry.endpoint,
                "details": entry.details,
                "created_at": entry.created_at.isoformat(),
            }
            for entry in items
        ]
    )
