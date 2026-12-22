"""Explotación real de las fallas (EPSS y catálogo KEV)"""
from alembic import op
import sqlalchemy as sa

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('vulnerabilities', sa.Column('epss', sa.Float(), nullable=True))
    op.add_column('vulnerabilities', sa.Column('exploited_since', sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column('vulnerabilities', 'exploited_since')
    op.drop_column('vulnerabilities', 'epss')
