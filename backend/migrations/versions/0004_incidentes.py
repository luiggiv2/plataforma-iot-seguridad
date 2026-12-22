"""Alertas repetidas en una sola y respuesta de la casa («falsa alarma»)"""
from alembic import op
import sqlalchemy as sa

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('alerts', sa.Column('occurrences', sa.Integer(), nullable=False, server_default='1'))
    op.add_column('alerts', sa.Column('last_seen', sa.DateTime(), nullable=True))
    op.add_column('alerts', sa.Column('verdict', sa.String(20), nullable=True))
    op.add_column('alerts', sa.Column('verdict_at', sa.DateTime(), nullable=True))
    # Sin esto no se podía borrar una alerta que hubiera enviado un aviso.
    op.drop_constraint('notifications_alert_id_fkey', 'notifications', type_='foreignkey')
    op.create_foreign_key('notifications_alert_id_fkey', 'notifications', 'alerts',
                          ['alert_id'], ['id'], ondelete='CASCADE')


def downgrade() -> None:
    op.drop_constraint('notifications_alert_id_fkey', 'notifications', type_='foreignkey')
    op.create_foreign_key('notifications_alert_id_fkey', 'notifications', 'alerts', ['alert_id'], ['id'])
    for columna in ('verdict_at', 'verdict', 'last_seen', 'occurrences'):
        op.drop_column('alerts', columna)
