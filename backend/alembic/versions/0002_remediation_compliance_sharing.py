"""remediation tracking, asset context, fix commands, auditor links, chain anchors

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-10
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Plain ADD COLUMN (no table rebuild): safe on SQLite and PostgreSQL.
    op.add_column('devices', sa.Column('criticality', sa.String(length=16), nullable=False,
                                       server_default='normal'))
    op.add_column('devices', sa.Column('owner', sa.String(length=128), nullable=True))
    op.add_column('devices', sa.Column('tags', sa.String(length=255), nullable=True))
    op.add_column('devices', sa.Column('notes', sa.Text(), nullable=True))
    op.add_column('checks', sa.Column('fix_commands', sa.Text(), nullable=True))

    op.create_table(
        'remediations',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.Column('check_ref_id', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('owner', sa.String(length=128), nullable=True),
        sa.Column('due_date', sa.String(length=10), nullable=True),
        sa.Column('note', sa.Text(), nullable=True),
        sa.Column('risk_reason', sa.Text(), nullable=True),
        sa.Column('risk_review_date', sa.String(length=10), nullable=True),
        sa.Column('opened_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('opened_evidence_id', sa.Integer(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_by', sa.String(length=64), nullable=True),
        sa.Column('fixed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('fixed_evidence_id', sa.Integer(), nullable=True),
        sa.Column('reopen_count', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['check_ref_id'], ['checks.id']),
        sa.ForeignKeyConstraint(['device_id'], ['devices.id']),
        sa.ForeignKeyConstraint(['fixed_evidence_id'], ['evidence.id']),
        sa.ForeignKeyConstraint(['opened_evidence_id'], ['evidence.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('device_id', 'check_ref_id', name='uq_remediation_device_check'),
    )
    op.create_index('ix_remediations_device_id', 'remediations', ['device_id'])
    op.create_index('ix_remediations_check_ref_id', 'remediations', ['check_ref_id'])
    op.create_index('ix_remediations_status', 'remediations', ['status'])

    op.create_table(
        'share_links',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('label', sa.String(length=128), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked', sa.Boolean(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('use_count', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_share_links_token_hash', 'share_links', ['token_hash'], unique=True)

    op.create_table(
        'chain_anchors',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('head_hash', sa.String(length=80), nullable=False),
        sa.Column('head_evidence_id', sa.Integer(), nullable=False),
        sa.Column('record_count', sa.Integer(), nullable=False),
        sa.Column('method', sa.String(length=16), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('detail', sa.Text(), nullable=True),
        sa.Column('token', sa.LargeBinary(), nullable=True),
        sa.Column('triggered_by', sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )


def downgrade() -> None:
    op.drop_table('chain_anchors')
    op.drop_index('ix_share_links_token_hash', table_name='share_links')
    op.drop_table('share_links')
    op.drop_index('ix_remediations_status', table_name='remediations')
    op.drop_index('ix_remediations_check_ref_id', table_name='remediations')
    op.drop_index('ix_remediations_device_id', table_name='remediations')
    op.drop_table('remediations')
    with op.batch_alter_table('checks') as b:
        b.drop_column('fix_commands')
    with op.batch_alter_table('devices') as b:
        b.drop_column('notes')
        b.drop_column('tags')
        b.drop_column('owner')
        b.drop_column('criticality')
