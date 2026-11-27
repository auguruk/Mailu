"""Record how each app token, OAuth grant and passkey was authorised.

A credential created by a session that did not satisfy two-factor
authentication is refused once its mailbox requires 2FA. Existing rows stay
NULL, which counts as not authorised with 2FA.

Revision ID: c4d8e2f1a6b3
Revises: b7e3c1a9d2f4
"""

from alembic import op
import sqlalchemy as sa


revision = 'c4d8e2f1a6b3'
down_revision = 'b7e3c1a9d2f4'
branch_labels = None
depends_on = None

TABLES = ('token', 'oauth2_authorization_code', 'oauth2_grant', 'passkey')


def upgrade():
    for table in TABLES:
        op.add_column(table, sa.Column('auth_method', sa.String(length=32), nullable=True))


def downgrade():
    for table in reversed(TABLES):
        with op.batch_alter_table(table) as batch:
            batch.drop_column('auth_method')
