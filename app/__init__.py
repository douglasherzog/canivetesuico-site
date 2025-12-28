import os

from dotenv import load_dotenv
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import text


db = SQLAlchemy()
csrf = CSRFProtect()


def create_app():
    load_dotenv(override=True)

    app = Flask(__name__, static_folder="static", template_folder="templates")
    env = (os.getenv("APP_ENV", "") or os.getenv("FLASK_ENV", "") or "").strip().lower()
    secret_key = (os.getenv("SECRET_KEY", "") or "").strip()
    if env in {"production", "prod"} and not secret_key:
        raise RuntimeError("SECRET_KEY deve ser definido em produção")
    app.secret_key = secret_key or "dev-secret-key"

    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"

    database_url = os.getenv("DATABASE_URL", "sqlite:///canivetesuico.db")
    app.config["SQLALCHEMY_DATABASE_URI"] = database_url
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)
    csrf.init_app(app)

    from app.routes import bp

    app.register_blueprint(bp)

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; base-uri 'self'; frame-ancestors 'none'",
        )
        return response

    with app.app_context():
        from app import models  # noqa: F401

        db.create_all()

        if database_url.startswith("sqlite"):
            cols = {row[1] for row in db.session.execute(text("PRAGMA table_info(dork)"))}
            if cols and "status" not in cols:
                db.session.execute(
                    text(
                        "ALTER TABLE dork ADD COLUMN status VARCHAR(30) NOT NULL DEFAULT 'Rascunho'"
                    )
                )
                db.session.commit()

            cols = {row[1] for row in db.session.execute(text("PRAGMA table_info(dork)"))}
            if cols and "purpose" not in cols:
                db.session.execute(text("ALTER TABLE dork ADD COLUMN purpose VARCHAR(200)"))
                db.session.commit()

            audit_cols = {row[1] for row in db.session.execute(text("PRAGMA table_info(audit_report)"))}
            if not audit_cols:
                db.create_all()

    return app
