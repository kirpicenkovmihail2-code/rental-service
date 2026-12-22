from flask import Flask, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import current_user, logout_user
from flask_wtf.csrf import CSRFError
from .config import Config
from .extensions import bcrypt, csrf, db, limiter, login_manager


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    bcrypt.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message = "Войдите в аккаунт для доступа к этой странице."
    login_manager.login_message_category = "warning"

    from . import models  # noqa: F401
    from .security import hash_session_token, log_event

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(models.User, int(user_id))
        except (TypeError, ValueError):
            return None

    @login_manager.unauthorized_handler
    def unauthorized():
        if request.path.startswith("/api/"):
            return jsonify({"error": "Authentication required"}), 401
        flash("Войдите в аккаунт для доступа к этой странице.", "warning")
        return redirect(url_for("auth.login", next=request.path))

    @app.before_request
    def check_session_state():
        if request.endpoint == "static" or not current_user.is_authenticated:
            return None
        if not current_user.is_active:
            logout_user()
            session.clear()
            flash("Ваш аккаунт заблокирован.", "danger")
            return redirect(url_for("auth.login"))
        raw_sid = session.get("sid")
        if raw_sid:
            sid_hash = hash_session_token(raw_sid)
            db_session = db.session.scalar(
                db.select(models.UserSession).filter_by(session_token_hash=sid_hash)
            )
            if not db_session or db_session.is_revoked or db_session.expires_at < models.utcnow():
                log_event(
                    "SESSION_REVOKED_OR_EXPIRED",
                    severity="WARNING",
                    details="Отклонён запрос с отозванной или истёкшей сессией",
                    user_id=current_user.id,
                )
                logout_user()
                session.clear()
                flash("Сессия завершена. Пожалуйста, войдите снова.", "warning")
                return redirect(url_for("auth.login"))
        return None

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "form-action 'self'; "
            "frame-ancestors 'none'"
        )
        return response

    from .routes import admin_bp, api_bp, auth_bp, client_bp, main_bp, staff_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(client_bp)
    app.register_blueprint(staff_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(api_bp)

    # REST API использует Bearer-токены для мутирующих запросов (защита от CSRF без cookies).
    # Все HTML-формы остаются под полной защитой CSRFProtect.
    csrf.exempt(api_bp)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        log_event("CSRF_REJECTED", severity="WARNING", details=str(error.description))
        if request.path.startswith("/api/"):
            return jsonify({"error": "CSRF token missing or invalid"}), 400
        return (
            render_template(
                "errors/error.html",
                code=400,
                title="Ошибка безопасности (CSRF)",
                message="Запрос отклонён системой защиты от CSRF-атак. Обновите страницу и повторите отправку формы.",
            ),
            400,
        )

    @app.errorhandler(403)
    def forbidden(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Forbidden"}), 403
        return (
            render_template(
                "errors/error.html",
                code=403,
                title="Доступ запрещён",
                message="У вашей учётной записи недостаточно прав для просмотра этой страницы.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found"}), 404
        return (
            render_template(
                "errors/error.html",
                code=404,
                title="Страница не найдена",
                message="Запрошенный ресурс не существует.",
            ),
            404,
        )

    @app.errorhandler(429)
    def too_many_requests(error):
        log_event(
            "RATE_LIMIT_EXCEEDED",
            severity="WARNING",
            details=f"Превышен лимит запросов: {error.description}",
        )
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": "Too many requests",
                        "details": str(error.description),
                    }
                ),
                429,
            )
        return (
            render_template(
                "errors/error.html",
                code=429,
                title="Слишком много запросов",
                message="Сработала защита Rate Limiting. Подождите минуту и повторите попытку.",
            ),
            429,
        )

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return (
            render_template(
                "errors/error.html",
                code=500,
                title="Внутренняя ошибка сервера",
                message="Произошла ошибка при обработке запроса. Попробуйте позже.",
            ),
            500,
        )

    return app
