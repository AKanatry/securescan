"""git repositories: per-project remote and webhook secret, per-scan branch and commit

Revision ID: 0003
Revises: 0002
Create Date: 2026-10-14
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("projects") as batch:
        batch.add_column(sa.Column("repo_url", sa.String(500), nullable=True))
        batch.add_column(sa.Column("repo_branch", sa.String(100), nullable=True))
        batch.add_column(sa.Column("webhook_secret", sa.String(64), nullable=True))
    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("branch", sa.String(100), nullable=True))
        batch.add_column(sa.Column("commit_sha", sa.String(64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scans") as batch:
        batch.drop_column("commit_sha")
        batch.drop_column("branch")
    with op.batch_alter_table("projects") as batch:
        batch.drop_column("webhook_secret")
        batch.drop_column("repo_branch")
        batch.drop_column("repo_url")
