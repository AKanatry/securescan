"""repository access token (sealed) and commit-status reporting settings

Revision ID: 0008
Revises: 0007
Create Date: 2026-10-14
"""
import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("projects") as batch:
        batch.add_column(sa.Column("repo_token", sa.Text(), nullable=True))
        batch.add_column(sa.Column("report_status", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("status_fail_on", sa.String(10), nullable=False, server_default="high"))


def downgrade() -> None:
    with op.batch_alter_table("projects") as batch:
        batch.drop_column("status_fail_on")
        batch.drop_column("report_status")
        batch.drop_column("repo_token")
