"""add browser chat selectors to targets

Revision ID: f49d7b0c2e11
Revises: c6e0c8776ca0
Create Date: 2026-12-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "f49d7b0c2e11"
down_revision: str | Sequence[str] | None = "c6e0c8776ca0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("browser_selectors", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("targets", "browser_selectors")
