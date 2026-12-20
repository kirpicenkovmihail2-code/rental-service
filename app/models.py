from datetime import datetime, timezone
from flask_login import UserMixin
from .extensions import db


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    ROLE_CLIENT = "client"
    ROLE_STAFF = "staff"
    ROLE_ADMIN = "admin"
    VALID_ROLES = (ROLE_CLIENT, ROLE_STAFF, ROLE_ADMIN)

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)

    # Персональные данные — хранятся в БД в зашифрованном виде (Fernet)
    full_name_enc = db.Column(db.Text, nullable=False)
    phone_enc = db.Column(db.Text, nullable=False)
    driver_doc_enc = db.Column(db.Text, nullable=False)

    # Пароль — только Bcrypt-хеш с автоматической «солью»
    password_hash = db.Column(db.String(128), nullable=False)

    role = db.Column(db.String(20), nullable=False, default=ROLE_CLIENT, index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    sessions = db.relationship("UserSession", back_populates="user", lazy="dynamic")
    payment_cards = db.relationship("PaymentCard", back_populates="user", lazy="dynamic")
    trips = db.relationship("Trip", back_populates="user", lazy="dynamic")
    security_logs = db.relationship("SecurityLog", back_populates="user", lazy="dynamic")

    def has_role(self, *roles):
        return self.role in roles

    @property
    def is_admin(self):
        return self.role == self.ROLE_ADMIN

    @property
    def is_staff(self):
        return self.role in (self.ROLE_STAFF, self.ROLE_ADMIN)


class UserSession(db.Model):
    __tablename__ = "user_sessions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # SHA-256 от токена сессии (сам токен в БД не храним)
    session_token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=False)
    user_agent = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_revoked = db.Column(db.Boolean, nullable=False, default=False)

    user = db.relationship("User", back_populates="sessions")


class Tariff(db.Model):
    __tablename__ = "tariffs"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    vehicle_type = db.Column(db.String(20), nullable=False, index=True)  # scooter / bike
    unlock_fee = db.Column(db.Numeric(10, 2), nullable=False, default=0)
    price_per_minute = db.Column(db.Numeric(10, 2), nullable=False)
    deposit_amount = db.Column(db.Numeric(10, 2), nullable=False, default=0)
    description = db.Column(db.String(255), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    vehicles = db.relationship("Vehicle", back_populates="tariff", lazy="dynamic")
    trips = db.relationship("Trip", back_populates="tariff", lazy="dynamic")


class Vehicle(db.Model):
    __tablename__ = "vehicles"

    STATUS_AVAILABLE = "available"
    STATUS_BOOKED = "booked"
    STATUS_IN_USE = "in_use"
    STATUS_MAINTENANCE = "maintenance"

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(20), unique=True, nullable=False, index=True)  # напр. SC-0001
    vehicle_type = db.Column(db.String(20), nullable=False, index=True)  # scooter / bike
    model = db.Column(db.String(100), nullable=False)
    battery_pct = db.Column(db.Integer, nullable=True)  # None для обычных велосипедов
    station_name = db.Column(db.String(120), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default=STATUS_AVAILABLE, index=True)
    tariff_id = db.Column(db.Integer, db.ForeignKey("tariffs.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    tariff = db.relationship("Tariff", back_populates="vehicles")
    trips = db.relationship("Trip", back_populates="vehicle", lazy="dynamic")


class PaymentCard(db.Model):
    __tablename__ = "payment_cards"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Полный номер карты (PAN) и CVV никогда не сохраняются в БД
    card_mask = db.Column(db.String(20), nullable=False)  # напр. **** 4242
    card_brand = db.Column(db.String(20), nullable=False)  # Mir / Visa / Mastercard
    exp_month_year = db.Column(db.String(7), nullable=False)  # MM/YY

    # Платёжный токен зашифрован Fernet + HMAC-отпечаток для проверки дубликатов
    encrypted_token = db.Column(db.Text, nullable=False)
    token_fingerprint = db.Column(db.String(64), unique=True, nullable=False, index=True)

    is_default = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User", back_populates="payment_cards")
    trips = db.relationship("Trip", back_populates="payment_card", lazy="dynamic")

    def to_safe_dict(self):
        return {
            "id": self.id,
            "card_mask": self.card_mask,
            "card_brand": self.card_brand,
            "exp_month_year": self.exp_month_year,
            "is_default": self.is_default,
        }


class Trip(db.Model):
    """Основная бизнес-таблица поездок (заполняется 5 000+ записями)."""

    __tablename__ = "trips"

    STATUS_BOOKED = "booked"
    STATUS_ACTIVE = "active"
    STATUS_COMPLETED = "completed"
    STATUS_CANCELLED = "cancelled"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    vehicle_id = db.Column(db.Integer, db.ForeignKey("vehicles.id"), nullable=False, index=True)
    tariff_id = db.Column(db.Integer, db.ForeignKey("tariffs.id"), nullable=False, index=True)
    payment_card_id = db.Column(
        db.Integer, db.ForeignKey("payment_cards.id", ondelete="SET NULL"), nullable=True
    )

    status = db.Column(db.String(20), nullable=False, default=STATUS_BOOKED, index=True)
    started_at = db.Column(db.DateTime, nullable=True, index=True)
    ended_at = db.Column(db.DateTime, nullable=True)
    duration_minutes = db.Column(db.Integer, nullable=False, default=0)
    distance_km = db.Column(db.Numeric(6, 2), nullable=False, default=0)
    total_cost = db.Column(db.Numeric(10, 2), nullable=False, default=0)
    comment = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    user = db.relationship("User", back_populates="trips")
    vehicle = db.relationship("Vehicle", back_populates="trips")
    tariff = db.relationship("Tariff", back_populates="trips")
    payment_card = db.relationship("PaymentCard", back_populates="trips")


class SecurityLog(db.Model):
    __tablename__ = "security_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_type = db.Column(db.String(50), nullable=False, index=True)
    severity = db.Column(db.String(15), nullable=False, default="INFO")  # INFO / WARNING / CRITICAL
    ip_address = db.Column(db.String(45), nullable=False)
    endpoint = db.Column(db.String(255), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    user = db.relationship("User", back_populates="security_logs")