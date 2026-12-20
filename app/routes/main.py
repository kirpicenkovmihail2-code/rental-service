from flask import Blueprint, render_template, request
from sqlalchemy import or_
from app.extensions import db
from app.models import Tariff, Vehicle
from app.security import detect_attack_patterns, log_event

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    available_count = db.session.scalar(
        db.select(db.func.count(Vehicle.id)).filter_by(status=Vehicle.STATUS_AVAILABLE)
    ) or 0
    scooter_count = db.session.scalar(
        db.select(db.func.count(Vehicle.id)).filter_by(
            vehicle_type="scooter", status=Vehicle.STATUS_AVAILABLE
        )
    ) or 0
    bike_count = db.session.scalar(
        db.select(db.func.count(Vehicle.id)).filter_by(
            vehicle_type="bike", status=Vehicle.STATUS_AVAILABLE
        )
    ) or 0
    tariffs = db.session.scalars(
        db.select(Tariff).filter_by(is_active=True).order_by(Tariff.price_per_minute)
    ).all()
    featured = db.session.scalars(
        db.select(Vehicle)
        .filter_by(status=Vehicle.STATUS_AVAILABLE)
        .order_by(Vehicle.id)
        .limit(6)
    ).all()
    return render_template(
        "main/index.html",
        available_count=available_count,
        scooter_count=scooter_count,
        bike_count=bike_count,
        tariffs=tariffs,
        featured=featured,
    )


@main_bp.route("/catalog")
def catalog():
    vehicle_type = request.args.get("type", "").strip()
    station = request.args.get("station", "").strip()
    only_available = request.args.get("available", "1") == "1"
    search_q = request.args.get("q", "").strip()[:100]
    page = request.args.get("page", 1, type=int)

    # Логируем подозрительные XSS/SQLi-паттерны в поисковом запросе.
    # Реальная защита обеспечена параметризацией ORM SQLAlchemy и экранированием Jinja2.
    if search_q:
        hits = detect_attack_patterns(search_q)
        if hits:
            log_event(
                f"{hits[0]}_ATTEMPT",
                severity="WARNING",
                details=f"Подозрительный поиск в каталоге ({', '.join(hits)}): {search_q}",
            )

    stmt = db.select(Vehicle)
    if vehicle_type in ("scooter", "bike"):
        stmt = stmt.filter_by(vehicle_type=vehicle_type)
    if station:
        stmt = stmt.filter_by(station_name=station)
    if only_available:
        stmt = stmt.filter_by(status=Vehicle.STATUS_AVAILABLE)
    if search_q:
        pattern = f"%{search_q}%"
        stmt = stmt.filter(
            or_(
                Vehicle.code.ilike(pattern),
                Vehicle.model.ilike(pattern),
                Vehicle.station_name.ilike(pattern),
            )
        )

    stmt = stmt.order_by(Vehicle.id)
    pagination = db.paginate(stmt, page=page, per_page=18, error_out=False)

    stations = db.session.scalars(
        db.select(Vehicle.station_name).distinct().order_by(Vehicle.station_name)
    ).all()

    return render_template(
        "main/catalog.html",
        pagination=pagination,
        vehicles=pagination.items,
        stations=stations,
        selected_type=vehicle_type,
        selected_station=station,
        only_available=only_available,
        search_q=search_q,
    )


@main_bp.route("/tariffs")
def tariffs():
    items = db.session.scalars(
        db.select(Tariff).filter_by(is_active=True).order_by(Tariff.vehicle_type, Tariff.price_per_minute)
    ).all()
    return render_template("main/tariffs.html", tariffs=items)