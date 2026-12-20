from .main import main_bp
from .auth import auth_bp
from .client import client_bp
from .staff import staff_bp
from .admin import admin_bp
from .api import api_bp

__all__ = ["main_bp", "auth_bp", "client_bp", "staff_bp", "admin_bp", "api_bp"]