import os

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import declarative_base, sessionmaker

from incident_platform_api.core.config import settings


DATABASE_URL = URL.create(
    "mysql+pymysql",
    username=settings.MYSQL_USER,
    password=settings.MYSQL_PASSWORD,
    host=settings.MYSQL_HOST,
    port=int(settings.MYSQL_PORT),
    database=settings.MYSQL_DATABASE,
)
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_tables(bind=None) -> None:
    from incident_platform_api.models import incident, invitation, operator, token_reissue, viewer

    _ = incident, operator, token_reissue, viewer
    from incident_agents import app_registry

    target = bind or engine
    Base.metadata.create_all(bind=target)
    app_registry.create_tables(target)
    ensure_schema_upgrades(target)


def ensure_schema_upgrades(bind) -> None:
    """Apply additive upgrades to tables created by earlier versions.

    Adds ``incident_analyses.application_id`` and ``users.role`` when missing, promotes accounts listed in
    ``OPERATOR_ADMIN_EMAILS``, and makes the earliest account an admin when no
    admin exists so that an existing installation is never locked out.
    """
    with bind.begin() as connection:
        incident_columns = {
            column["name"] for column in inspect(connection).get_columns("incident_analyses")
        }
        if "application_id" not in incident_columns:
            connection.execute(
                text("ALTER TABLE incident_analyses ADD COLUMN application_id VARCHAR(120) NULL")
            )
            connection.execute(
                text(
                    "CREATE INDEX ix_incident_analyses_application_id "
                    "ON incident_analyses (application_id)"
                )
            )
        columns = {column["name"] for column in inspect(connection).get_columns("users")}
        if "role" not in columns:
            connection.execute(
                text("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'viewer'")
            )
        admin_emails = [
            email.strip().casefold()
            for email in os.getenv("OPERATOR_ADMIN_EMAILS", "").split(",")
            if email.strip()
        ]
        for email in admin_emails:
            connection.execute(
                text("UPDATE users SET role = 'admin' WHERE email = :email"),
                {"email": email},
            )
        has_admin = connection.execute(
            text("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1")
        ).first()
        if has_admin is None:
            first = connection.execute(text("SELECT id FROM users ORDER BY id LIMIT 1")).first()
            if first is not None:
                connection.execute(
                    text("UPDATE users SET role = 'admin' WHERE id = :id"),
                    {"id": first[0]},
                )
