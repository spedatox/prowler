"""Initial PROWLER schema."""
from alembic import op
import sqlalchemy as sa

revision = "0001"
down_revision = None


def upgrade():
    op.create_table(
        "users", sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("tenant", sa.String(36), nullable=False), sa.Column("oid", sa.String(36), nullable=False),
        sa.Column("username", sa.String(254), nullable=False, index=True),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("classification", sa.String(20), nullable=False),
        sa.Column("first_seen", sa.Float, nullable=False), sa.Column("last_seen", sa.Float, nullable=False),
        sa.UniqueConstraint("tenant", "oid"),
    )
    op.create_table(
        "devices", sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("mac", sa.String(17), nullable=False, index=True),
        sa.Column("first_seen", sa.Float, nullable=False), sa.Column("last_seen", sa.Float, nullable=False),
        sa.UniqueConstraint("user_id", "mac"),
    )
    op.create_table(
        "sessions", sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), index=True),
        sa.Column("device_id", sa.Integer, sa.ForeignKey("devices.id")),
        sa.Column("ip", sa.String(45), nullable=False, index=True),
        sa.Column("mac", sa.String(17), nullable=False), sa.Column("ssid", sa.String(32), nullable=False),
        sa.Column("controller_id", sa.String(256), nullable=False, index=True),
        sa.Column("authenticated", sa.Float, nullable=False), sa.Column("authorized", sa.Float),
        sa.Column("expires", sa.Float, nullable=False),
        sa.Column("status", sa.String(24), nullable=False, index=True),
        sa.Column("result", sa.String(24), nullable=False),
    )
    op.create_table(
        "flows", sa.Column("state", sa.String(64), primary_key=True),
        sa.Column("browser", sa.String(64), nullable=False),
        sa.Column("purpose", sa.String(12), nullable=False),
        sa.Column("network_key", sa.String(64), unique=True), sa.Column("ticket", sa.Text),
        sa.Column("request", sa.Text, nullable=False),
        sa.Column("expires", sa.Float, nullable=False, index=True),
        sa.Column("consumed", sa.Boolean, nullable=False),
    )
    op.create_table(
        "admin_sessions", sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("actor", sa.String(75), nullable=False), sa.Column("expires", sa.Float, nullable=False, index=True),
    )
    op.create_table(
        "audit_events", sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("timestamp", sa.Float, nullable=False, index=True),
        sa.Column("action", sa.String(32), nullable=False, index=True),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("actor", sa.String(75)), sa.Column("subject", sa.String(75)),
    )


def downgrade():
    for table in ("audit_events", "admin_sessions", "flows", "sessions", "devices", "users"):
        op.drop_table(table)
