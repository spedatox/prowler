from sqlalchemy import Float, ForeignKey, String, Text, UniqueConstraint, create_engine, event
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant", "oid"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant: Mapped[str] = mapped_column(String(36))
    oid: Mapped[str] = mapped_column(String(36))
    username: Mapped[str] = mapped_column(String(254), index=True)
    name: Mapped[str] = mapped_column(String(256))
    classification: Mapped[str] = mapped_column(String(20))
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float)


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (UniqueConstraint("user_id", "mac"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    mac: Mapped[str] = mapped_column(String(17), index=True)
    first_seen: Mapped[float] = mapped_column(Float)
    last_seen: Mapped[float] = mapped_column(Float)


class Session(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id"))
    ip: Mapped[str] = mapped_column(String(45), index=True)
    mac: Mapped[str] = mapped_column(String(17))
    ssid: Mapped[str] = mapped_column(String(32))
    controller_id: Mapped[str] = mapped_column(String(256), index=True)
    authenticated: Mapped[float] = mapped_column(Float)
    authorized: Mapped[float | None] = mapped_column(Float)
    expires: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(24), index=True)
    result: Mapped[str] = mapped_column(String(24))


class Flow(Base):
    __tablename__ = "flows"
    state: Mapped[str] = mapped_column(String(64), primary_key=True)
    browser: Mapped[str] = mapped_column(String(64))
    purpose: Mapped[str] = mapped_column(String(12))
    network_key: Mapped[str | None] = mapped_column(String(64), unique=True)
    ticket: Mapped[str | None] = mapped_column(Text)
    request: Mapped[str] = mapped_column(Text)
    expires: Mapped[float] = mapped_column(Float, index=True)
    consumed: Mapped[bool] = mapped_column(default=False)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    actor: Mapped[str] = mapped_column(String(75))
    expires: Mapped[float] = mapped_column(Float, index=True)


class Audit(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[float] = mapped_column(Float, index=True)
    action: Mapped[str] = mapped_column(String(32), index=True)
    outcome: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str | None] = mapped_column(String(75))
    subject: Mapped[str | None] = mapped_column(String(75))


def engine_for(path):
    engine = create_engine(URL.create("sqlite", database=path), connect_args={"timeout": 10}, hide_parameters=True)

    @event.listens_for(engine, "connect")
    def pragmas(connection, _record):
        connection.create_function("casefold", 1, str.casefold, deterministic=True)
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")

    return engine


def database(path):
    return sessionmaker(engine_for(path), expire_on_commit=False)


def migrate(path):
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parent.parent
    config = Config()
    config.set_main_option("script_location", str(root / "migrations"))
    engine = engine_for(path)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
    finally:
        engine.dispose()
