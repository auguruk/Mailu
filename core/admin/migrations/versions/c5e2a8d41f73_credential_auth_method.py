"""Record how app tokens and OAuth grants were authorised; token expiry

Revision ID: c5e2a8d41f73
Revises: a7d3e9c41b58
Create Date: 2026-11-28 17:00:00.000000

Existing tokens and grants get no method. They count as created from a
password session, so mailboxes that must use single sign-on can no longer
use them (see mailu.sso_policy.credential_allowed).
"""

from alembic import op
import sqlalchemy as sa

revision = 'c5e2a8d41f73'
down_revision = 'a7d3e9c41b58'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('token') as batch:
        batch.add_column(sa.Column('auth_method', sa.String(length=32), nullable=True))
        batch.add_column(sa.Column('expires_at', sa.Date(), nullable=True))
    with op.batch_alter_table('oauth2_authorization_code') as batch:
        batch.add_column(sa.Column('auth_method', sa.String(length=32), nullable=True))
    with op.batch_alter_table('oauth2_grant') as batch:
        batch.add_column(sa.Column('auth_method', sa.String(length=32), nullable=True))


def downgrade():
    with op.batch_alter_table('oauth2_grant') as batch:
        batch.drop_column('auth_method')
    with op.batch_alter_table('oauth2_authorization_code') as batch:
        batch.drop_column('auth_method')
    with op.batch_alter_table('token') as batch:
        batch.drop_column('expires_at')
        batch.drop_column('auth_method')
