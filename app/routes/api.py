from flask import Blueprint, jsonify, request
from flask_login import current_user
from sqlalchemy import or_
from app.extensions import db, limiter
from app.models import PaymentCard, SecurityLog, Tariff, Trip, Vehicle
from app.security import detect_attack_patterns, log_event

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


@api_bp.route("/health")
@limiter.limit("30 per minute")
def health():
    return jsonify({"status": "ok", "service": "scooter-bike-rental"})


@api_bp.route("/tariffs")
@limiter.limit("10 per minute")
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
@limiter.limit("10 per minute")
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


@api_bp.route("/me/cards")
@limiter.limit("15 per minute")
def my_cards():
    if not current_user.is_authenticated:
        return jsonify({"error": "Authentication required"}), 401
    cards = db.session.scalars(
        db.select(PaymentCard).filter_by(user_id=current_user.id)
    ).all()
    # В ответ отдаются только безопасные маски — токены и отпечатки скрыты
    return jsonify([c.to_safe_dict() for c in cards])


@api_bp.route("/me/trips")
@limiter.limit("20 per minute")
def my_trips():
    if not current_user.is_authenticated:
        return jsonify({"error": "Authentication required"}), 401
    trips = db.session.scalars(
        db.select(Trip)
        .filter_by(user_id=current_user.id)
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
                "created_at": t.created_at.isoformat(),
            }
            for t in trips
        ]
    )


@api_bp.route("/admin/logs")
@limiter.limit("15 per minute")
def admin_logs():
    if not current_user.is_authenticated:
        return jsonify({"error": "Authentication required"}), 401
    if not current_user.is_admin:
        log_event(
            "ACCESS_DENIED",
            severity="WARNING",
            details=f"Попытка доступа к /api/v1/admin/logs с ролью '{current_user.role}'",
            user_id=current_user.id,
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