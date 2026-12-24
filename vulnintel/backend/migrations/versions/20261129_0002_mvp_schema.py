"""Add connector checkpoints and dead-letter storage.

Revision ID: 20261129_0002
Revises: 20261129_0001
"""
from collections.abc import Sequence

from alembic import op

revision: str = "20261129_0002"
down_revision: str | None = "20261129_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """CREATE TABLE IF NOT EXISTS connector_checkpoint (
        id SERIAL PRIMARY KEY,
        connector VARCHAR(64) UNIQUE NOT NULL,
        checkpoint_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_connector_checkpoint_checkpoint_at "
        "ON connector_checkpoint (checkpoint_at)"
    )
    op.execute(
        """CREATE TABLE IF NOT EXISTS dead_letter (
        id SERIAL PRIMARY KEY,
        source VARCHAR(255) NOT NULL,
        external_id VARCHAR(255),
        payload_hash VARCHAR(64) NOT NULL,
        reason TEXT NOT NULL,
        payload JSON NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_dead_letter_source ON dead_letter (source)")
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_dead_letter_payload_hash "
        "ON dead_letter (payload_hash)"
    )


def downgrade() -> None:
    op.drop_index("ix_dead_letter_payload_hash", "dead_letter")
    op.drop_index("ix_dead_letter_source", "dead_letter")
    op.drop_table("dead_letter")
    op.drop_index("ix_connector_checkpoint_checkpoint_at", "connector_checkpoint")
    op.drop_table("connector_checkpoint")
