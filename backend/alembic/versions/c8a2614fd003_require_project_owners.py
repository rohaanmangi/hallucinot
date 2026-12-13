"""require ownership for projects and scans after legacy cleanup

Revision ID: c8a2614fd003
Revises: b7814d8ac019
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c8a2614fd003"
down_revision: str | Sequence[str] | None = "b7814d8ac019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("projects", "owner_id", existing_type=sa.Uuid(), nullable=False)
    op.alter_column("scans", "owner_id", existing_type=sa.Uuid(), nullable=False)


def downgrade() -> None:
    op.alter_column("scans", "owner_id", existing_type=sa.Uuid(), nullable=True)
    op.alter_column("projects", "owner_id", existing_type=sa.Uuid(), nullable=True)
