"""Add LLM call logging for Phase 3.

Revision ID: 20261129_0004
Revises: 20261129_0003
"""
from collections.abc import Sequence

from alembic import op

revision: str = "20261129_0004"
down_revision: str | None = "20261129_0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """CREATE TABLE IF NOT EXISTS llm_call_log (
        id SERIAL PRIMARY KEY,
        provider VARCHAR(64) NOT NULL,
        model VARCHAR(128) NOT NULL,
        prompt_version VARCHAR(32) NOT NULL,
        prompt_hash VARCHAR(64) NOT NULL,
        input_tokens INTEGER,
        output_tokens INTEGER,
        cost_estimate FLOAT,
        success BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )"""
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_llm_call_log_provider "
        "ON llm_call_log (provider)"
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS llm_call_log CASCADE")
