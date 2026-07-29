"""add_scope_sub_to_refresh_tokens

Revision ID: 9c617002c0a8
Revises: 1065640c0eef
Create Date: 2026-07-29 16:38:36.419299

"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9c617002c0a8"
down_revision: Union[str, Sequence[str], None] = "1065640c0eef"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column("refresh_tokens", sa.Column("scope", sa.String(length=512), nullable=True))
    op.add_column("refresh_tokens", sa.Column("sub", sa.String(length=255), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("refresh_tokens", "sub")
    op.drop_column("refresh_tokens", "scope")
