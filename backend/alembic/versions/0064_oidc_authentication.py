"""Allow password-less accounts and store the OIDC issuer and subject for single sign-on.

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
    op.alter_column("users", "hashed_password", existing_type=sa.String(255), nullable=True)
    op.add_column("users", sa.Column("oidc_issuer", sa.String(255), nullable=True))
    op.add_column("users", sa.Column("oidc_subject", sa.String(255), nullable=True))
    op.create_unique_constraint("uq_users_oidc_identity", "users", ["oidc_issuer", "oidc_subject"])


def downgrade() -> None:
    op.drop_constraint("uq_users_oidc_identity", "users", type_="unique")
    op.drop_column("users", "oidc_subject")
    op.drop_column("users", "oidc_issuer")
    # Fails if OIDC-only accounts without a password exist; remove or migrate them first.
    op.alter_column("users", "hashed_password", existing_type=sa.String(255), nullable=False)
