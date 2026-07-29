"""add_is_resource_server_to_clients

Revision ID: d2a75893bc4e
Revises: 9c617002c0a8
Create Date: 2026-07-29 17:00:00.000000

"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d2a75893bc4e"
down_revision: Union[str, Sequence[str], None] = "9c617002c0a8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "clients",
        sa.Column(
            "is_resource_server",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("clients", "is_resource_server")
