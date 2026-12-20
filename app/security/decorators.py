from functools import wraps
from flask import abort, flash, redirect, url_for
from flask_login import current_user, logout_user
from app.extensions import login_manager
from .audit import log_event


def role_required(*allowed_roles):
    """Ограничивает доступ к маршруту по ролям и логирует попытки обхода (403)."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()

            if not current_user.is_active:
                log_event(
                    "BLOCKED_USER_ACCESS",
                    severity="WARNING",
                    details="Попытка доступа заблокированного пользователя",
                    user_id=current_user.id,
                )
                logout_user()
                flash("Ваш аккаунт заблокирован администратором.", "danger")
                return redirect(url_for("auth.login"))

            if current_user.role not in allowed_roles:
                log_event(
                    "ACCESS_DENIED",
                    severity="WARNING",
                    details=(
                        f"Недостаточно прав: роль '{current_user.role}', "
                        f"требуется {allowed_roles}"
                    ),
                    user_id=current_user.id,
                )
                abort(403)

            return view_func(*args, **kwargs)

        return wrapped

    return decorator