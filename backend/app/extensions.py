"""Flask extension instances initialized without application context."""
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_cors import CORS
from flask_limiter import Limiter
from flask_socketio import SocketIO


def _default_rate_limit_key() -> str:
    """Lazy wrapper avoiding circular imports while using trusted-proxy IP resolution."""
    from app.auth.rate_limit import rate_limit_ip_key
    return rate_limit_ip_key()


db = SQLAlchemy()
migrate = Migrate()
cors = CORS()
limiter = Limiter(
    key_func=_default_rate_limit_key,
    default_limits=["200 per day", "50 per hour"],
)
socketio = SocketIO(cors_allowed_origins="*")
