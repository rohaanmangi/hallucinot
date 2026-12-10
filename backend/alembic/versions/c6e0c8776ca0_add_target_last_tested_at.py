"""add target last tested timestamp

Revision ID: c6e0c8776ca0
Revises: 32453a9deb72
Create Date: 2026-12-09
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c6e0c8776ca0"
down_revision: str | Sequence[str] | None = "32453a9deb72"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("targets", sa.Column("last_tested_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    op.drop_column("targets", "last_tested_at")
