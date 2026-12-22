from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import or_
from app.extensions import bcrypt, db
from app.forms import AdminCreateUserForm, AdminEditUserForm, TariffForm
from app.models import PaymentCard, SecurityLog, Tariff, Trip, User, UserSession
from app.security import decrypt_text, encrypt_text, log_event, role_required

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/")
@login_required
@role_required(User.ROLE_ADMIN)
def dashboard():
    users_count = db.session.scalar(db.select(db.func.count(User.id))) or 0
    trips_count = db.session.scalar(db.select(db.func.count(Trip.id))) or 0
    cards_count = db.session.scalar(db.select(db.func.count(PaymentCard.id))) or 0
    logs_warn = db.session.scalar(
        db.select(db.func.count(SecurityLog.id)).filter(
            SecurityLog.severity.in_(["WARNING", "CRITICAL"])
        )
    ) or 0
    recent_logs = db.session.scalars(
        db.select(SecurityLog).order_by(SecurityLog.created_at.desc()).limit(12)
    ).all()

    return render_template(
        "admin/dashboard.html",
        users_count=users_count,
        trips_count=trips_count,
        cards_count=cards_count,
        logs_warn=logs_warn,
        recent_logs=recent_logs,
    )


@admin_bp.route("/users")
@login_required
@role_required(User.ROLE_ADMIN)
def users():
    role = request.args.get("role", "").strip()
    page = request.args.get("page", 1, type=int)

    stmt = db.select(User)
    if role in User.VALID_ROLES:
        stmt = stmt.filter_by(role=role)
    stmt = stmt.order_by(User.id.desc())
    pagination = db.paginate(stmt, page=page, per_page=25, error_out=False)

    rows = []
    for u in pagination.items:
        full_name = decrypt_text(u.full_name_enc)
        phone = decrypt_text(u.phone_enc)
        rows.append(
            {
                "id": u.id,
                "email": u.email,
                "full_name": full_name,
                "phone_masked": f"***{phone[-4:]}" if len(phone) >= 4 else "***",
                "role": u.role,
                "is_active": u.is_active,
                "created_at": u.created_at,
            }
        )

    return render_template(
        "admin/users.html",
        pagination=pagination,
        users=rows,
        selected_role=role,
    )


@admin_bp.route("/users/new", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_ADMIN)
def create_user():
    form = AdminCreateUserForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if db.session.scalar(db.select(User).filter_by(email=email)):
            flash("Пользователь с таким email уже существует.", "danger")
            return render_template("admin/user_new.html", form=form)

        user = User(
            email=email,
            full_name_enc=encrypt_text(form.full_name.data.strip()),
            phone_enc=encrypt_text(form.phone.data.strip()),
            driver_doc_enc=encrypt_text(form.driver_doc.data.strip()),
            password_hash=bcrypt.generate_password_hash(form.password.data).decode("utf-8"),
            role=form.role.data,
            is_active=bool(form.is_active.data),
        )
        db.session.add(user)
        db.session.commit()

        log_event(
            "ADMIN_USER_CREATED",
            severity="INFO",
            details=f"Создан пользователь id={user.id} ({email}), роль '{user.role}'",
            user_id=current_user.id,
        )
        flash(f"Пользователь {email} успешно создан.", "success")
        return redirect(url_for("admin.users"))

    return render_template("admin/user_new.html", form=form)


@admin_bp.route("/users/<int:user_id>", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_ADMIN)
def edit_user(user_id):
    user = db.session.get(User, user_id)
    if not user:
        abort(404)

    form = AdminEditUserForm()
    if request.method == "GET":
        form.full_name.data = decrypt_text(user.full_name_enc)
        form.email.data = user.email
        form.phone.data = decrypt_text(user.phone_enc)
        form.driver_doc.data = decrypt_text(user.driver_doc_enc)
        form.role.data = user.role
        form.is_active.data = user.is_active

    if form.validate_on_submit():
        if user.id == current_user.id and (
            form.role.data != User.ROLE_ADMIN or not form.is_active.data
        ):
            flash("Нельзя снять с себя права администратора или заблокировать себя.", "danger")
            return redirect(url_for("admin.edit_user", user_id=user.id))

        new_email = form.email.data.strip().lower()
        conflict = db.session.scalar(
            db.select(User).filter(User.email == new_email, User.id != user.id)
        )
        if conflict:
            flash("Другой пользователь уже использует этот email.", "danger")
            return render_template("admin/user_edit.html", target=user, form=form)

        old_role = user.role
        old_active = user.is_active
        user.email = new_email
        user.full_name_enc = encrypt_text(form.full_name.data.strip())
        user.phone_enc = encrypt_text(form.phone.data.strip())
        user.driver_doc_enc = encrypt_text(form.driver_doc.data.strip())
        user.role = form.role.data
        user.is_active = bool(form.is_active.data)

        pwd_changed = False
        if form.new_password.data:
            user.password_hash = bcrypt.generate_password_hash(form.new_password.data).decode("utf-8")
            pwd_changed = True

        if not user.is_active or pwd_changed:
            active_sessions = db.session.scalars(
                db.select(UserSession).filter_by(user_id=user.id, is_revoked=False)
            ).all()
            for sess in active_sessions:
                sess.is_revoked = True

        db.session.commit()

        if pwd_changed:
            log_event(
                "ADMIN_PASSWORD_RESET",
                severity="WARNING",
                details=f"Администратор изменил пароль пользователя id={user.id} ({user.email})",
                user_id=current_user.id,
            )
        log_event(
            "ADMIN_USER_UPDATED",
            severity="INFO",
            details=(
                f"Обновлён пользователь id={user.id} ({user.email}): "
                f"role {old_role}->{user.role}, active {old_active}->{user.is_active}, "
                f"password_reset={pwd_changed}"
            ),
            user_id=current_user.id,
        )
        flash("Данные пользователя обновлены.", "success")
        return redirect(url_for("admin.users"))

    return render_template("admin/user_edit.html", target=user, form=form)


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
@role_required(User.ROLE_ADMIN)
def delete_user(user_id):
    user = db.session.get(User, user_id)
    if not user:
        abort(404)
    if user.id == current_user.id:
        flash("Нельзя удалить свою учётную запись.", "danger")
        return redirect(url_for("admin.users"))

    trips_count = db.session.scalar(
        db.select(db.func.count(Trip.id)).filter_by(user_id=user.id)
    ) or 0
    if trips_count > 0:
        flash(
            f"У пользователя есть поездки ({trips_count}). Для сохранности отчётности заблокируйте аккаунт вместо удаления.",
            "warning",
        )
        return redirect(url_for("admin.edit_user", user_id=user.id))

    email = user.email
    db.session.delete(user)
    db.session.commit()
    log_event(
        "ADMIN_USER_DELETED",
        severity="WARNING",
        details=f"Удалён пользователь id={user_id} ({email})",
        user_id=current_user.id,
    )
    flash(f"Пользователь {email} удалён.", "info")
    return redirect(url_for("admin.users"))


@admin_bp.route("/tariffs", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_ADMIN)
def tariffs():
    form = TariffForm()
    if form.validate_on_submit():
        name = form.name.data.strip()
        if db.session.scalar(db.select(Tariff).filter_by(name=name)):
            flash("Тариф с таким названием уже существует.", "danger")
        else:
            tariff = Tariff(
                name=name,
                vehicle_type=form.vehicle_type.data,
                unlock_fee=form.unlock_fee.data,
                price_per_minute=form.price_per_minute.data,
                deposit_amount=form.deposit_amount.data,
                description=(form.description.data or "").strip() or None,
                is_active=bool(form.is_active.data),
            )
            db.session.add(tariff)
            db.session.commit()
            log_event(
                "TARIFF_CREATED",
                severity="INFO",
                details=f"Создан тариф '{tariff.name}'",
                user_id=current_user.id,
            )
            flash(f"Тариф «{tariff.name}» создан.", "success")
            return redirect(url_for("admin.tariffs"))

    items = db.session.scalars(db.select(Tariff).order_by(Tariff.id)).all()
    return render_template("admin/tariffs.html", tariffs=items, form=form)


@admin_bp.route("/tariffs/<int:tariff_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(User.ROLE_ADMIN)
def edit_tariff(tariff_id):
    tariff = db.session.get(Tariff, tariff_id)
    if not tariff:
        abort(404)

    form = TariffForm(obj=tariff)
    if form.validate_on_submit():
        tariff.name = form.name.data.strip()
        tariff.vehicle_type = form.vehicle_type.data
        tariff.unlock_fee = form.unlock_fee.data
        tariff.price_per_minute = form.price_per_minute.data
        tariff.deposit_amount = form.deposit_amount.data
        tariff.description = (form.description.data or "").strip() or None
        tariff.is_active = bool(form.is_active.data)
        db.session.commit()

        log_event(
            "TARIFF_UPDATED",
            severity="INFO",
            details=f"Обновлён тариф '{tariff.name}'",
            user_id=current_user.id,
        )
        flash("Тариф обновлён.", "success")
        return redirect(url_for("admin.tariffs"))

    return render_template("admin/tariff_edit.html", tariff=tariff, form=form)


@admin_bp.route("/logs")
@login_required
@role_required(User.ROLE_ADMIN)
def logs():
    event_type = request.args.get("event_type", "").strip()
    severity = request.args.get("severity", "").strip()
    search_q = request.args.get("q", "").strip()[:100]
    page = request.args.get("page", 1, type=int)

    stmt = db.select(SecurityLog)
    if event_type:
        stmt = stmt.filter_by(event_type=event_type)
    if severity in ("INFO", "WARNING", "CRITICAL"):
        stmt = stmt.filter_by(severity=severity)
    if search_q:
        pattern = f"%{search_q}%"
        stmt = stmt.filter(
            or_(
                SecurityLog.details.ilike(pattern),
                SecurityLog.endpoint.ilike(pattern),
                SecurityLog.ip_address.ilike(pattern),
            )
        )
    stmt = stmt.order_by(SecurityLog.created_at.desc())
    pagination = db.paginate(stmt, page=page, per_page=30, error_out=False)

    event_types = db.session.scalars(
        db.select(SecurityLog.event_type).distinct().order_by(SecurityLog.event_type)
    ).all()

    return render_template(
        "admin/logs.html",
        pagination=pagination,
        logs=pagination.items,
        event_types=event_types,
        selected_event=event_type,
        selected_severity=severity,
        search_q=search_q,
    )


@admin_bp.route("/sessions")
@login_required
@role_required(User.ROLE_ADMIN)
def sessions():
    items = db.session.scalars(
        db.select(UserSession).order_by(UserSession.created_at.desc()).limit(50)
    ).all()
    return render_template("admin/sessions.html", sessions=items)


@admin_bp.route("/sessions/<int:session_id>/revoke", methods=["POST"])
@login_required
@role_required(User.ROLE_ADMIN)
def revoke_session(session_id):
    item = db.session.get(UserSession, session_id)
    if not item:
        abort(404)
    item.is_revoked = True
    db.session.commit()
    log_event(
        "SESSION_REVOKED",
        severity="WARNING",
        details=f"Администратор отозвал сессию id={item.id} (user_id={item.user_id})",
        user_id=current_user.id,
    )
    flash(f"Сессия #{item.id} отозвана.", "info")
    return redirect(url_for("admin.sessions"))
