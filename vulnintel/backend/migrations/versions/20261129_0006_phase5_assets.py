"""Add asset and asset-finding tables for Phase 5.

Revision ID: 20261129_0006
Revises: 20261129_0005
"""
from collections.abc import Sequence

from alembic import op

revision: str = "20261129_0006"
down_revision: str | None = "20261129_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """CREATE TABLE IF NOT EXISTS asset (
        id SERIAL PRIMARY KEY,
        external_id VARCHAR(255) UNIQUE NOT NULL,
        criticality FLOAT NOT NULL,
        internet_exposed BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        """CREATE TABLE IF NOT EXISTS asset_finding (
        id SERIAL PRIMARY KEY,
        asset_id INTEGER NOT NULL REFERENCES asset(id),
        vulnerability_id INTEGER NOT NULL REFERENCES vulnerability(id),
        priority_score FLOAT NOT NULL,
        evidence JSON NOT NULL
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_asset_finding_asset_id "
        "ON asset_finding (asset_id)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_asset_finding_vulnerability_id "
        "ON asset_finding (vulnerability_id)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS asset_finding CASCADE")
    op.execute("DROP TABLE IF EXISTS asset CASCADE")
