"""Add OIDC identity bindings and nullable user passwords.

Revision ID: 0064_oidc_authentication
Revises: 0063_weekly_voice_default
"""

import sqlalchemy as sa

from alembic import op

revision = "0064_oidc_authentication"
down_revision = "0063_weekly_voice_default"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "users",
        "hashed_password",
        existing_type=sa.String(length=255),
        nullable=True,
    )
    op.create_table(
        "user_oidc_identities",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("issuer", sa.String(length=500), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("email_at_link", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("issuer", "subject", name="uq_user_oidc_identities_issuer_subject"),
        sa.UniqueConstraint("user_id", "issuer", name="uq_user_oidc_identities_user_issuer"),
    )
    op.create_index(
        "ix_user_oidc_identities_user_id",
        "user_oidc_identities",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_user_oidc_identities_user_id", table_name="user_oidc_identities")
    op.drop_table("user_oidc_identities")
    # Only safe when no OIDC-only accounts with NULL hashed_password remain.
    op.alter_column(
        "users",
        "hashed_password",
        existing_type=sa.String(length=255),
        nullable=False,
    )
