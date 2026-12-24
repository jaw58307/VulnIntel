"""Add Phase 2 alert subscriptions and delivery records.

Revision ID: 20261129_0003
Revises: 20261129_0002
"""
from collections.abc import Sequence

from alembic import op

revision: str = "20261129_0003"
down_revision: str | None = "20261129_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """CREATE TABLE IF NOT EXISTS alert_subscription (
        id SERIAL PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        webhook_url TEXT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        min_epss FLOAT,
        kev_only BOOLEAN NOT NULL DEFAULT FALSE,
        products JSON NOT NULL DEFAULT '[]',
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery (
        id SERIAL PRIMARY KEY,
        subscription_id INTEGER NOT NULL REFERENCES alert_subscription(id),
        vulnerability_id INTEGER NOT NULL REFERENCES vulnerability(id),
        status VARCHAR(32) NOT NULL,
        response_status INTEGER,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_alert_delivery_subscription_id "
        "ON alert_delivery (subscription_id)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_alert_delivery_vulnerability_id "
        "ON alert_delivery (vulnerability_id)"
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_alert_delivery_status ON alert_delivery (status)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS alert_delivery CASCADE")
    op.execute("DROP TABLE IF EXISTS alert_subscription CASCADE")
