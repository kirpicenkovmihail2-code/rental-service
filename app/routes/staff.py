from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from app.extensions import db
from app.forms import VehicleForm
from app.models import Tariff, Trip, User, Vehicle
from app.security import log_event, role_required

staff_bp = Blueprint("staff", __name__, url_prefix="/staff")


@staff_bp.route("/")
@login_required
@role_required(User.ROLE_STAFF, User.ROLE_ADMIN)
def dashboard():
    fleet_total = db.session.scalar(db.select(db.func.count(Vehicle.id))) or 0
    fleet_available = db.session.scalar(
        db.select(db.func.count(Vehicle.id)).filter_by(status=Vehicle.STATUS_AVAILABLE)
    ) or 0
    fleet_maintenance = db.session.scalar(
        db.select(db.func.count(Vehicle.id)).filter_by(status=Vehicle.STATUS_MAINTENANCE)
    ) or 0
    active_trips = db.session.scalar(
        db.select(db.func.count(Trip.id)).filter(
            Trip.status.in_([Trip.STATUS_BOOKED, Trip.STATUS_ACTIVE])
        )
    ) or 0
    recent_trips = db.session.scalars(
        db.select(Trip).order_by(Trip.created_at.desc()).limit(10)
    ).all()
    return render_template(
        "staff/dashboard.html",
        fleet_total=fleet_total,
        fleet_available=fleet_available,
        fleet_maintenance=fleet_maintenance,
        active_trips=active_trips,
        recent_trips=recent_trips,
    )


@staff_bp.route("/vehicles")
@login_required
@role_required(User.ROLE_STAFF, User.ROLE_ADMIN)
def vehicles():
    status = request.args.get("status", "").strip()
    page = request.args.get("page", 1, type=int)

    stmt = db.select(Vehicle)
    if status in (
        Vehicle.STATUS_AVAILABLE,
        Vehicle.STATUS_BOOKED,
        Vehicle.STATUS_IN_USE,
        Vehicle.STATUS_MAINTENANCE,
    ):
        stmt = stmt.filter_by(status=status)
    stmt = stmt.order_by(Vehicle.id.desc())
    pagination = db.paginate(stmt, page=page, per_page=20, error_out=False)

    return render_template(
        "staff/vehicles.html",
        pagination=pagination,
        vehicles=pagination.items,
        selected_status=status,
    )


@staff_bp.route("/vehicles/new", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_STAFF, User.ROLE_ADMIN)
def create_vehicle():
    form = VehicleForm()
    tariffs = db.session.scalars(db.select(Tariff).order_by(Tariff.name)).all()
    form.tariff_id.choices = [(t.id, f"{t.name} ({t.vehicle_type})") for t in tariffs]

    if form.validate_on_submit():
        code = form.code.data.strip().upper()
        if db.session.scalar(db.select(Vehicle).filter_by(code=code)):
            flash("Транспорт с таким кодом уже существует.", "danger")
            return render_template("staff/vehicle_form.html", form=form, title="Добавить транспорт")

        vehicle = Vehicle(
            code=code,
            vehicle_type=form.vehicle_type.data,
            model=form.model.data.strip(),
            battery_pct=form.battery_pct.data,
            station_name=form.station_name.data.strip(),
            status=form.status.data,
            tariff_id=form.tariff_id.data,
        )
        db.session.add(vehicle)
        db.session.commit()

        log_event(
            "VEHICLE_CREATED",
            severity="INFO",
            details=f"Добавлено ТС {vehicle.code} ({vehicle.model})",
            user_id=current_user.id,
        )
        flash(f"Транспорт {vehicle.code} добавлен.", "success")
        return redirect(url_for("staff.vehicles"))

    return render_template("staff/vehicle_form.html", form=form, title="Добавить транспорт")


@staff_bp.route("/vehicles/<int:vehicle_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_STAFF, User.ROLE_ADMIN)
def edit_vehicle(vehicle_id):
    vehicle = db.session.get(Vehicle, vehicle_id)
    if not vehicle:
        abort(404)

    form = VehicleForm(obj=vehicle)
    tariffs = db.session.scalars(db.select(Tariff).order_by(Tariff.name)).all()
    form.tariff_id.choices = [(t.id, f"{t.name} ({t.vehicle_type})") for t in tariffs]

    if form.validate_on_submit():
        new_code = form.code.data.strip().upper()
        conflict = db.session.scalar(
            db.select(Vehicle).filter(Vehicle.code == new_code, Vehicle.id != vehicle.id)
        )
        if conflict:
            flash("Другое ТС уже использует этот код.", "danger")
            return render_template(
                "staff/vehicle_form.html", form=form, title=f"Редактирование {vehicle.code}"
            )

        vehicle.code = new_code
        vehicle.vehicle_type = form.vehicle_type.data
        vehicle.model = form.model.data.strip()
        vehicle.battery_pct = form.battery_pct.data
        vehicle.station_name = form.station_name.data.strip()
        vehicle.status = form.status.data
        vehicle.tariff_id = form.tariff_id.data
        db.session.commit()

        log_event(
            "VEHICLE_UPDATED",
            severity="INFO",
            details=f"Обновлено ТС {vehicle.code}, статус: {vehicle.status}",
            user_id=current_user.id,
        )
        flash(f"Данные ТС {vehicle.code} обновлены.", "success")
        return redirect(url_for("staff.vehicles"))

    return render_template(
        "staff/vehicle_form.html", form=form, title=f"Редактирование {vehicle.code}"
    )


@staff_bp.route("/trips")
@login_required
@role_required(User.ROLE_STAFF, User.ROLE_ADMIN)
def trips():
    status = request.args.get("status", "").strip()
    page = request.args.get("page", 1, type=int)

    stmt = db.select(Trip)
    if status in (
        Trip.STATUS_BOOKED,
        Trip.STATUS_ACTIVE,
        Trip.STATUS_COMPLETED,
        Trip.STATUS_CANCELLED,
    ):
        stmt = stmt.filter_by(status=status)
    stmt = stmt.order_by(Trip.created_at.desc())
    pagination = db.paginate(stmt, page=page, per_page=25, error_out=False)

    return render_template(
        "staff/trips.html",
        pagination=pagination,
        trips=pagination.items,
        selected_status=status,
    )


@staff_bp.route("/trips/<int:trip_id>/status", methods=["POST"])
@login_required
@role_required(User.ROLE_STAFF, User.ROLE_ADMIN)
def update_trip_status(trip_id):
    trip = db.session.get(Trip, trip_id)
    if not trip:
        abort(404)
    new_status = request.form.get("status", "").strip()
    if new_status not in (Trip.STATUS_CANCELLED, Trip.STATUS_COMPLETED):
        flash("Недопустимый статус.", "danger")
        return redirect(url_for("staff.trips"))

    old_status = trip.status
    trip.status = new_status
    if trip.vehicle.status in (Vehicle.STATUS_BOOKED, Vehicle.STATUS_IN_USE):
        trip.vehicle.status = Vehicle.STATUS_AVAILABLE
    db.session.commit()

    log_event(
        "STAFF_TRIP_STATUS_CHANGED",
        severity="INFO",
        details=f"Поездка id={trip.id}: {old_status} -> {new_status}",
        user_id=current_user.id,
    )
    flash(f"Статус поездки #{trip.id} изменён на {new_status}.", "success")
    return redirect(url_for("staff.trips"))