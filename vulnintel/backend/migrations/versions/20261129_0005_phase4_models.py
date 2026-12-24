"""Add CVSS model registry for Phase 4.

Revision ID: 20261129_0005
Revises: 20261129_0004
"""
from collections.abc import Sequence

from alembic import op

revision: str = "20261129_0005"
down_revision: str | None = "20261129_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """CREATE TABLE IF NOT EXISTS cvss_model_registry (
        id SERIAL PRIMARY KEY,
        version VARCHAR(64) UNIQUE NOT NULL,
        metrics JSON NOT NULL,
        evaluation_report JSON NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS cvss_model_registry CASCADE")
