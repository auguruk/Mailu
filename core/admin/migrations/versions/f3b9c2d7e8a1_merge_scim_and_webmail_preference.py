"""Merge the SCIM provisioning and webmail preference migration branches

Revision ID: f3b9c2d7e8a1
Revises: e7c9a4f2b631, da2450b982af
Create Date: 2026-11-28 12:00:00.000000

Both branches only add independent columns and tables, so the merge has no
schema changes of its own.
"""

# revision identifiers, used by Alembic.
revision = 'f3b9c2d7e8a1'
down_revision = ('e7c9a4f2b631', 'da2450b982af')
branch_labels = None
depends_on = None


def upgrade():
    pass


def downgrade():
    pass
