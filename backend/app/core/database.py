import os
from urllib.parse import quote_plus

from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker


def _build_database_url() -> str:
    explicit = os.getenv("DATABASE_URL")
    if explicit:
        return explicit

    provider = os.getenv("DATABASE_PROVIDER", "sqlite").strip().lower()
    if provider == "oracle":
        user = quote_plus(os.getenv("ORACLE_USER", "netsentinel"))
        password = quote_plus(os.getenv("ORACLE_PASSWORD", "netsentinel"))
        host = os.getenv("ORACLE_HOST", "localhost")
        port = os.getenv("ORACLE_PORT", "1521")
        service = os.getenv("ORACLE_SERVICE", "FREEPDB1")
        return f"oracle+oracledb://{user}:{password}@{host}:{port}/?service_name={service}"
    if provider in {"postgres", "postgresql"}:
        return os.getenv(
            "POSTGRES_URL",
            "postgresql+psycopg://netsentinel:netsentinel@localhost:5432/netsentinel",
        )
    return "sqlite:///./netsentinel.db"


DATABASE_URL = _build_database_url()
DATABASE_PROVIDER = (
    "oracle" if DATABASE_URL.startswith("oracle")
    else "postgresql" if DATABASE_URL.startswith("postgresql")
    else "sqlite" if DATABASE_URL.startswith("sqlite")
    else "other"
)

engine_kwargs = {"pool_pre_ping": True}
if DATABASE_PROVIDER == "sqlite":
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    engine_kwargs.update({
        "pool_size": int(os.getenv("DB_POOL_SIZE", "5")),
        "max_overflow": int(os.getenv("DB_MAX_OVERFLOW", "10")),
        "pool_recycle": int(os.getenv("DB_POOL_RECYCLE", "1800")),
    })

engine = create_engine(DATABASE_URL, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def database_status() -> dict:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1 FROM DUAL") if DATABASE_PROVIDER == "oracle" else text("SELECT 1"))
        return {"provider": DATABASE_PROVIDER, "connected": True}
    except Exception as exc:
        return {"provider": DATABASE_PROVIDER, "connected": False, "error": str(exc)[:200]}


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
