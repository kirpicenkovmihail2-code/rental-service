import secrets
from datetime import timedelta
from urllib.parse import urlparse
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user
from app.extensions import bcrypt, db, limiter
from app.forms import LoginForm, RegisterForm
from app.models import User, UserSession, utcnow
from app.security import (
    detect_attack_patterns,
    encrypt_text,
    get_client_ip,
    hash_session_token,
    log_event,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _is_safe_next_url(target: str | None) -> bool:
    if not target:
        return False
    parsed = urlparse(target)
    return (
        not parsed.scheme
        and not parsed.netloc
        and target.startswith("/")
        and not target.startswith(("//", "/\\"))
    )


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("client.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        full_name = form.full_name.data.strip()
        phone = form.phone.data.strip()
        driver_doc = form.driver_doc.data.strip()

        hits = detect_attack_patterns(full_name) + detect_attack_patterns(driver_doc)
        if hits:
            log_event(
                f"{hits[0]}_ATTEMPT",
                severity="WARNING",
                details=f"Подозрительный ввод при регистрации ({', '.join(set(hits))})",
            )

        existing = db.session.scalar(db.select(User).filter_by(email=email))
        if existing:
            flash("Пользователь с таким email уже зарегистрирован.", "danger")
            return render_template("auth/register.html", form=form)

        password_hash = bcrypt.generate_password_hash(form.password.data).decode("utf-8")
        user = User(
            email=email,
            full_name_enc=encrypt_text(full_name),
            phone_enc=encrypt_text(phone),
            driver_doc_enc=encrypt_text(driver_doc),
            password_hash=password_hash,
            role=User.ROLE_CLIENT,
            is_active=True,
        )
        db.session.add(user)
        db.session.commit()

        log_event(
            "USER_REGISTERED",
            severity="INFO",
            details=f"Создан клиентский аккаунт: {email}",
            user_id=user.id,
        )
        flash("Регистрация прошла успешно! Теперь войдите в аккаунт.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("client.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = db.session.scalar(db.select(User).filter_by(email=email))

        if not user or not bcrypt.check_password_hash(user.password_hash, form.password.data):
            log_event(
                "LOGIN_FAIL",
                severity="WARNING",
                details=f"Неудачная попытка входа для email: {email}",
                user_id=user.id if user else None,
            )
            flash("Неверный email или пароль.", "danger")
            return render_template("auth/login.html", form=form)

        if not user.is_active:
            log_event(
                "BLOCKED_USER_LOGIN",
                severity="WARNING",
                details=f"Попытка входа заблокированного пользователя: {email}",
                user_id=user.id,
            )
            flash("Ваш аккаунт заблокирован администратором.", "danger")
            return render_template("auth/login.html", form=form)

        # Очищаем старую сессию перед авторизацией (защита от Session Fixation)
        session.clear()
        login_user(user, remember=form.remember.data)
        session.permanent = True

        # Сохраняем в БД только SHA-256 хеш идентификатора сессии
        raw_sid = secrets.token_urlsafe(32)
        session["sid"] = raw_sid
        lifetime = current_app.config.get("PERMANENT_SESSION_LIFETIME", timedelta(hours=2))
        db_session = UserSession(
            user_id=user.id,
            session_token_hash=hash_session_token(raw_sid),
            ip_address=get_client_ip(),
            user_agent=(request.headers.get("User-Agent") or "")[:255],
            expires_at=utcnow() + lifetime,
            is_revoked=False,
        )
        db.session.add(db_session)
        db.session.commit()

        log_event(
            "LOGIN_OK",
            severity="INFO",
            details=f"Успешный вход ({user.role}): {email}",
            user_id=user.id,
        )

        next_page = request.args.get("next")
        if _is_safe_next_url(next_page):
            return redirect(next_page)
        if user.is_admin:
            return redirect(url_for("admin.dashboard"))
        if user.role == User.ROLE_STAFF:
            return redirect(url_for("staff.dashboard"))
        return redirect(url_for("client.dashboard"))

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    raw_sid = session.get("sid")
    if raw_sid:
        sid_hash = hash_session_token(raw_sid)
        db_session = db.session.scalar(
            db.select(UserSession).filter_by(session_token_hash=sid_hash)
        )
        if db_session:
            db_session.is_revoked = True
            db.session.commit()

    log_event(
        "LOGOUT",
        severity="INFO",
        details="Выход пользователя из системы",
        user_id=current_user.id,
    )
    logout_user()
    session.clear()
    flash("Вы вышли из аккаунта.", "info")
    return redirect(url_for("main.index"))