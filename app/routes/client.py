import csv
import io
import math
from decimal import Decimal
from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required
from app.extensions import bcrypt, db, limiter
from app.forms import BindCardForm, BookingForm, ChangePasswordForm, FinishTripForm
from app.models import PaymentCard, Tariff, Trip, User, UserSession, Vehicle, utcnow
from app.security import (
    compute_card_fingerprint,
    decrypt_text,
    detect_attack_patterns,
    detect_card_brand,
    encrypt_text,
    generate_payment_token,
    hash_session_token,
    log_event,
    mask_card_number,
    normalize_card_number,
    role_required,
)

client_bp = Blueprint("client", __name__, url_prefix="/client")


def _mask_secret(value: str, visible_tail: int = 4) -> str:
    if len(value) <= visible_tail:
        return "*" * len(value)
    return f"{'*' * min(6, len(value) - visible_tail)}{value[-visible_tail:]}"


def _sanitize_csv_cell(value) -> str:
    text = str(value) if value is not None else ""
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


@client_bp.route("/dashboard")
@login_required
def dashboard():
    profile = {
        "full_name": decrypt_text(current_user.full_name_enc),
        "phone": _mask_secret(decrypt_text(current_user.phone_enc), 4),
        "driver_doc": _mask_secret(decrypt_text(current_user.driver_doc_enc), 3),
        "email": current_user.email,
        "role": current_user.role,
    }
    cards = db.session.scalars(
        db.select(PaymentCard)
        .filter_by(user_id=current_user.id)
        .order_by(PaymentCard.is_default.desc(), PaymentCard.created_at.desc())
    ).all()
    active_trips = db.session.scalars(
        db.select(Trip)
        .filter(
            Trip.user_id == current_user.id,
            Trip.status.in_([Trip.STATUS_BOOKED, Trip.STATUS_ACTIVE]),
        )
        .order_by(Trip.created_at.desc())
    ).all()
    recent_trips = db.session.scalars(
        db.select(Trip)
        .filter_by(user_id=current_user.id)
        .order_by(Trip.created_at.desc())
        .limit(5)
    ).all()
    total_trips = db.session.scalar(
        db.select(db.func.count(Trip.id)).filter_by(user_id=current_user.id)
    ) or 0
    total_spent = db.session.scalar(
        db.select(db.func.coalesce(db.func.sum(Trip.total_cost), 0)).filter_by(
            user_id=current_user.id, status=Trip.STATUS_COMPLETED
        )
    ) or Decimal("0.00")

    return render_template(
        "client/dashboard.html",
        profile=profile,
        cards=cards,
        active_trips=active_trips,
        recent_trips=recent_trips,
        total_trips=total_trips,
        total_spent=total_spent,
        finish_form=FinishTripForm(),
    )


@client_bp.route("/password", methods=["GET", "POST"])
@login_required
@limiter.limit("5 per minute", methods=["POST"])
def change_password():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not bcrypt.check_password_hash(current_user.password_hash, form.current_password.data):
            log_event(
                "PASSWORD_CHANGE_FAIL",
                severity="WARNING",
                details="Неверный текущий пароль при попытке смены",
                user_id=current_user.id,
            )
            flash("Текущий пароль указан неверно.", "danger")
            return render_template("client/password.html", form=form)

        current_user.password_hash = bcrypt.generate_password_hash(
            form.new_password.data
        ).decode("utf-8")

        current_sid_hash = hash_session_token(session["sid"]) if session.get("sid") else None
        other_sessions = db.session.scalars(
            db.select(UserSession).filter_by(user_id=current_user.id, is_revoked=False)
        ).all()
        for sess in other_sessions:
            if not current_sid_hash or sess.session_token_hash != current_sid_hash:
                sess.is_revoked = True

        db.session.commit()
        log_event(
            "PASSWORD_CHANGED",
            severity="INFO",
            details="Пользователь самостоятельно сменил пароль; прочие сессии отозваны",
            user_id=current_user.id,
        )
        flash("Пароль успешно обновлён.", "success")
        return redirect(url_for("client.dashboard"))

    return render_template("client/password.html", form=form)


@client_bp.route("/cards", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_CLIENT)
@limiter.limit("10 per minute", methods=["POST"])
def cards():
    form = BindCardForm()
    if form.validate_on_submit():
        digits = normalize_card_number(form.card_number.data)
        fingerprint = compute_card_fingerprint(current_user.id, digits)

        duplicate = db.session.scalar(
            db.select(PaymentCard).filter_by(token_fingerprint=fingerprint)
        )
        if duplicate:
            flash("Эта карта уже привязана к вашему аккаунту.", "warning")
            return redirect(url_for("client.cards"))

        raw_token = generate_payment_token()
        encrypted_token = encrypt_text(raw_token)
        card_mask = mask_card_number(digits)
        card_brand = detect_card_brand(digits)

        if form.is_default.data:
            existing_cards = db.session.scalars(
                db.select(PaymentCard).filter_by(user_id=current_user.id, is_default=True)
            ).all()
            for item in existing_cards:
                item.is_default = False

        card = PaymentCard(
            user_id=current_user.id,
            card_mask=card_mask,
            card_brand=card_brand,
            exp_month_year=form.exp_month_year.data.strip(),
            encrypted_token=encrypted_token,
            token_fingerprint=fingerprint,
            is_default=bool(form.is_default.data),
        )
        db.session.add(card)
        db.session.commit()

        user_card_count = db.session.scalar(
            db.select(db.func.count(PaymentCard.id)).filter_by(user_id=current_user.id)
        )
        if user_card_count == 1 and not card.is_default:
            card.is_default = True
            db.session.commit()

        log_event(
            "CARD_BOUND",
            severity="INFO",
            details=f"Привязана карта {card_brand} {card_mask} (токен зашифрован Fernet)",
            user_id=current_user.id,
        )
        flash(f"Карта {card_brand} {card_mask} безопасно привязана.", "success")
        return redirect(url_for("client.cards"))

    user_cards = db.session.scalars(
        db.select(PaymentCard)
        .filter_by(user_id=current_user.id)
        .order_by(PaymentCard.is_default.desc(), PaymentCard.created_at.desc())
    ).all()
    return render_template("client/cards.html", form=form, cards=user_cards)


@client_bp.route("/cards/<int:card_id>/default", methods=["POST"])
@login_required
@role_required(User.ROLE_CLIENT)
def set_default_card(card_id):
    card = db.session.get(PaymentCard, card_id)
    if not card:
        abort(404)
    if card.user_id != current_user.id:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"Попытка изменить чужую карту id={card_id}",
            user_id=current_user.id,
        )
        abort(403)

    all_cards = db.session.scalars(
        db.select(PaymentCard).filter_by(user_id=current_user.id)
    ).all()
    for item in all_cards:
        item.is_default = item.id == card.id
    db.session.commit()
    flash(f"Карта {card.card_brand} {card.card_mask} выбрана основной.", "success")
    return redirect(url_for("client.cards"))


@client_bp.route("/cards/<int:card_id>/delete", methods=["POST"])
@login_required
@role_required(User.ROLE_CLIENT)
def delete_card(card_id):
    card = db.session.get(PaymentCard, card_id)
    if not card:
        abort(404)
    if card.user_id != current_user.id:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"Попытка удалить чужую карту id={card_id}",
            user_id=current_user.id,
        )
        abort(403)

    active_using = db.session.scalar(
        db.select(db.func.count(Trip.id)).filter(
            Trip.payment_card_id == card.id,
            Trip.status.in_([Trip.STATUS_BOOKED, Trip.STATUS_ACTIVE]),
        )
    )
    if active_using:
        flash("Нельзя удалить карту, привязанную к активной поездке.", "warning")
        return redirect(url_for("client.cards"))

    old_trips = db.session.scalars(
        db.select(Trip).filter_by(payment_card_id=card.id)
    ).all()
    for t in old_trips:
        t.payment_card_id = None

    label = f"{card.card_brand} {card.card_mask}"
    db.session.delete(card)
    db.session.commit()

    log_event(
        "CARD_DELETED",
        severity="INFO",
        details=f"Удалена карта {label} и её платёжный токен",
        user_id=current_user.id,
    )
    flash(f"Карта {label} удалена.", "info")
    return redirect(url_for("client.cards"))


@client_bp.route("/book/<int:vehicle_id>", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_CLIENT)
@limiter.limit("15 per minute", methods=["POST"])
def book_vehicle(vehicle_id):
    vehicle = db.session.get(Vehicle, vehicle_id)
    if not vehicle:
        abort(404)

    user_cards = db.session.scalars(
        db.select(PaymentCard)
        .filter_by(user_id=current_user.id)
        .order_by(PaymentCard.is_default.desc(), PaymentCard.created_at.desc())
    ).all()
    if not user_cards:
        flash("Сначала привяжите банковскую карту для бронирования.", "warning")
        return redirect(url_for("client.cards"))

    form = BookingForm()
    form.payment_card_id.choices = [
        (c.id, f"{c.card_brand} {c.card_mask} (до {c.exp_month_year})") for c in user_cards
    ]

    if form.validate_on_submit():
        locked_vehicle = db.session.scalar(
            db.select(Vehicle).filter_by(id=vehicle_id).with_for_update()
        )
        if not locked_vehicle or locked_vehicle.status != Vehicle.STATUS_AVAILABLE:
            db.session.rollback()
            flash("Этот транспорт уже занят или находится на обслуживании.", "warning")
            return redirect(url_for("main.catalog"))

        card = db.session.get(PaymentCard, form.payment_card_id.data)
        if not card or card.user_id != current_user.id:
            db.session.rollback()
            log_event(
                "IDOR_ATTEMPT",
                severity="CRITICAL",
                details=f"Подмена payment_card_id={form.payment_card_id.data} при бронировании",
                user_id=current_user.id,
            )
            abort(403)

        comment = (form.comment.data or "").strip()
        hits = detect_attack_patterns(comment)
        if hits:
            log_event(
                f"{hits[0]}_ATTEMPT",
                severity="WARNING",
                details=f"Подозрительный комментарий к бронированию ({', '.join(hits)}): {comment}",
                user_id=current_user.id,
                commit=False,
            )

        trip = Trip(
            user_id=current_user.id,
            vehicle_id=locked_vehicle.id,
            tariff_id=locked_vehicle.tariff_id,
            payment_card_id=card.id,
            status=Trip.STATUS_BOOKED,
            comment=comment or None,
        )
        locked_vehicle.status = Vehicle.STATUS_BOOKED
        db.session.add(trip)
        db.session.commit()

        log_event(
            "TRIP_BOOKED",
            severity="INFO",
            details=f"Бронирование ТС {locked_vehicle.code}, поездка id={trip.id}",
            user_id=current_user.id,
        )
        flash(f"Транспорт {locked_vehicle.code} забронирован!", "success")
        return redirect(url_for("client.trip_detail", trip_id=trip.id))

    if vehicle.status != Vehicle.STATUS_AVAILABLE:
        flash("Этот транспорт сейчас недоступен для бронирования.", "warning")
        return redirect(url_for("main.catalog"))

    return render_template("client/book.html", vehicle=vehicle, form=form)


@client_bp.route("/trips/<int:trip_id>/start", methods=["POST"])
@login_required
@role_required(User.ROLE_CLIENT)
def start_trip(trip_id):
    trip = db.session.get(Trip, trip_id)
    if not trip:
        abort(404)
    if trip.user_id != current_user.id:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"Попытка начать чужую поездку id={trip_id}",
            user_id=current_user.id,
        )
        abort(403)
    if trip.status != Trip.STATUS_BOOKED:
        flash("Эту поездку нельзя начать в текущем статусе.", "warning")
        return redirect(url_for("client.trip_detail", trip_id=trip.id))

    trip.status = Trip.STATUS_ACTIVE
    trip.started_at = utcnow()
    trip.vehicle.status = Vehicle.STATUS_IN_USE
    db.session.commit()

    log_event(
        "TRIP_STARTED",
        severity="INFO",
        details=f"Начата поездка id={trip.id}, ТС {trip.vehicle.code}",
        user_id=current_user.id,
    )
    flash("Поездка началась! Удачной дороги.", "success")
    return redirect(url_for("client.trip_detail", trip_id=trip.id))


@client_bp.route("/trips/<int:trip_id>/finish", methods=["POST"])
@login_required
@role_required(User.ROLE_CLIENT)
def finish_trip(trip_id):
    trip = db.session.get(Trip, trip_id)
    if not trip:
        abort(404)
    if trip.user_id != current_user.id:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"Попытка завершить чужую поездку id={trip_id}",
            user_id=current_user.id,
        )
        abort(403)
    if trip.status != Trip.STATUS_ACTIVE:
        flash("Завершить можно только активную поездку.", "warning")
        return redirect(url_for("client.trip_detail", trip_id=trip.id))

    form = FinishTripForm()
    distance_km = Decimal("0.00")
    if form.validate_on_submit() and form.distance_km.data is not None:
        distance_km = Decimal(form.distance_km.data).quantize(Decimal("0.01"))

    ended_at = utcnow()
    started = trip.started_at or ended_at
    minutes = max(1, int(math.ceil((ended_at - started).total_seconds() / 60)))
    tariff = db.session.get(Tariff, trip.tariff_id)
    unlock = Decimal(tariff.unlock_fee)
    rate = Decimal(tariff.price_per_minute)
    total_cost = (unlock + rate * Decimal(minutes)).quantize(Decimal("0.01"))

    trip.ended_at = ended_at
    trip.duration_minutes = minutes
    trip.distance_km = distance_km
    trip.total_cost = total_cost
    trip.status = Trip.STATUS_COMPLETED
    trip.vehicle.status = Vehicle.STATUS_AVAILABLE
    db.session.commit()

    log_event(
        "TRIP_COMPLETED",
        severity="INFO",
        details=f"Завершена поездка id={trip.id}: {minutes} мин, {total_cost} руб.",
        user_id=current_user.id,
    )
    flash(f"Поездка завершена. Итого: {total_cost} ₽ ({minutes} мин).", "success")
    return redirect(url_for("client.trip_detail", trip_id=trip.id))


@client_bp.route("/trips/<int:trip_id>/cancel", methods=["POST"])
@login_required
@role_required(User.ROLE_CLIENT)
def cancel_trip(trip_id):
    trip = db.session.get(Trip, trip_id)
    if not trip:
        abort(404)
    if trip.user_id != current_user.id:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"Попытка отменить чужую поездку id={trip_id}",
            user_id=current_user.id,
        )
        abort(403)
    if trip.status != Trip.STATUS_BOOKED:
        flash("Отменить можно только забронированную поездку.", "warning")
        return redirect(url_for("client.trip_detail", trip_id=trip.id))

    trip.status = Trip.STATUS_CANCELLED
    trip.vehicle.status = Vehicle.STATUS_AVAILABLE
    db.session.commit()

    log_event(
        "TRIP_CANCELLED",
        severity="INFO",
        details=f"Отменена поездка id={trip.id}",
        user_id=current_user.id,
    )
    flash("Бронирование отменено.", "info")
    return redirect(url_for("client.trips"))


@client_bp.route("/trips")
@login_required
@role_required(User.ROLE_CLIENT)
def trips():
    status = request.args.get("status", "").strip()
    page = request.args.get("page", 1, type=int)

    stmt = db.select(Trip).filter_by(user_id=current_user.id)
    if status in (
        Trip.STATUS_BOOKED,
        Trip.STATUS_ACTIVE,
        Trip.STATUS_COMPLETED,
        Trip.STATUS_CANCELLED,
    ):
        stmt = stmt.filter_by(status=status)
    stmt = stmt.order_by(Trip.created_at.desc())

    pagination = db.paginate(stmt, page=page, per_page=20, error_out=False)

    stats = db.session.execute(
        db.select(
            db.func.count(Trip.id),
            db.func.coalesce(db.func.sum(Trip.duration_minutes), 0),
            db.func.coalesce(db.func.sum(Trip.distance_km), 0),
            db.func.coalesce(db.func.sum(Trip.total_cost), 0),
        ).filter_by(user_id=current_user.id, status=Trip.STATUS_COMPLETED)
    ).one()

    return render_template(
        "client/trips.html",
        pagination=pagination,
        trips=pagination.items,
        selected_status=status,
        completed_count=stats[0],
        total_minutes=stats[1],
        total_km=stats[2],
        total_cost=stats[3],
    )


@client_bp.route("/trips/<int:trip_id>")
@login_required
def trip_detail(trip_id):
    trip = db.session.get(Trip, trip_id)
    if not trip:
        abort(404)
    if trip.user_id != current_user.id and not current_user.is_staff:
        log_event(
            "IDOR_ATTEMPT",
            severity="CRITICAL",
            details=f"Попытка просмотра чужой поездки id={trip_id}",
            user_id=current_user.id,
        )
        abort(403)
    return render_template(
        "client/trip_detail.html",
        trip=trip,
        finish_form=FinishTripForm(),
    )


@client_bp.route("/trips/export")
@login_required
@role_required(User.ROLE_CLIENT)
def export_trips_csv():
    user_trips = db.session.scalars(
        db.select(Trip)
        .filter_by(user_id=current_user.id)
        .order_by(Trip.created_at.desc())
        .limit(500)
    ).all()

    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(
        [
            "ID поездки",
            "Дата создания",
            "Код ТС",
            "Тариф",
            "Статус",
            "Длительность (мин)",
            "Расстояние (км)",
            "Стоимость (руб)",
            "Комментарий",
        ]
    )
    for t in user_trips:
        writer.writerow(
            [
                t.id,
                t.created_at.strftime("%Y-%m-%d %H:%M"),
                _sanitize_csv_cell(t.vehicle.code),
                _sanitize_csv_cell(t.tariff.name),
                t.status,
                t.duration_minutes,
                f"{t.distance_km:.2f}",
                f"{t.total_cost:.2f}",
                _sanitize_csv_cell(t.comment or ""),
            ]
        )

    log_event(
        "TRIPS_EXPORTED",
        severity="INFO",
        details=f"Выгрузка CSV-отчёта ({len(user_trips)} строк)",
        user_id=current_user.id,
    )
    return Response(
        buffer.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=trips_report.csv"},
    )
