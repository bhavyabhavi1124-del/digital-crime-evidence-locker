"""Add cases and suspects tables

Revision ID: 68a6e0da0768
Revises: 
Create Date: 2026-12-09 04:06:39.508696

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '68a6e0da0768'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table('users'):
        op.create_table(
            'users',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('username', sa.String(length=64), nullable=False),
            sa.Column('email', sa.String(length=120), nullable=False),
            sa.Column('full_name', sa.String(length=120), nullable=False),
            sa.Column('badge_or_staff_id', sa.String(length=50), nullable=False),
            sa.Column('role', sa.String(length=30), nullable=False),
            sa.Column('password_hash', sa.String(length=255), nullable=False),
            sa.Column('is_active', sa.Boolean(), nullable=False),
            sa.Column('failed_login_count', sa.Integer(), nullable=False),
            sa.Column('locked_until', sa.DateTime(), nullable=True),
            sa.Column('lockout_alert_sent', sa.Boolean(), nullable=False),
            sa.Column('last_login_at', sa.DateTime(), nullable=True),
            sa.Column('created_by_id', sa.Integer(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.Column('updated_at', sa.DateTime(), nullable=False),
            sa.CheckConstraint(
                "role IN ('admin', 'police_staff', 'evidence_staff', 'investigator')",
                name='ck_users_valid_role',
            ),
            sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('id'),
            sa.UniqueConstraint('email'),
            sa.UniqueConstraint('badge_or_staff_id'),
        )
        with op.batch_alter_table('users', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_users_username'), ['username'], unique=True)
            batch_op.create_index(batch_op.f('ix_users_role'), ['role'], unique=False)
            batch_op.create_index(batch_op.f('ix_users_is_active'), ['is_active'], unique=False)

    if not inspector.has_table('login_attempts'):
        op.create_table(
            'login_attempts',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('user_id', sa.Integer(), nullable=True),
            sa.Column('username_attempted', sa.String(length=64), nullable=False),
            sa.Column('ip_address', sa.String(length=45), nullable=True),
            sa.Column('user_agent', sa.String(length=255), nullable=True),
            sa.Column('success', sa.Boolean(), nullable=False),
            sa.Column('failure_reason', sa.String(length=100), nullable=True),
            sa.Column('triggered_lockout', sa.Boolean(), nullable=False),
            sa.Column('alert_sent', sa.Boolean(), nullable=False),
            sa.Column('attempted_at', sa.DateTime(), nullable=False),
            sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('id'),
        )
        with op.batch_alter_table('login_attempts', schema=None) as batch_op:
            batch_op.create_index('ix_login_attempts_user_time', ['username_attempted', 'attempted_at'], unique=False)
            batch_op.create_index('ix_login_attempts_ip_time', ['ip_address', 'attempted_at'], unique=False)

    if not inspector.has_table('audit_logs'):
        op.create_table(
            'audit_logs',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('user_id', sa.Integer(), nullable=True),
            sa.Column('username_snapshot', sa.String(length=64), nullable=True),
            sa.Column('role_snapshot', sa.String(length=30), nullable=True),
            sa.Column('action', sa.String(length=80), nullable=False),
            sa.Column('target_type', sa.String(length=50), nullable=True),
            sa.Column('target_id', sa.String(length=64), nullable=True),
            sa.Column('outcome', sa.String(length=20), nullable=False),
            sa.Column('ip_address', sa.String(length=45), nullable=True),
            sa.Column('user_agent', sa.String(length=255), nullable=True),
            sa.Column('details', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(), nullable=False),
            sa.CheckConstraint("outcome IN ('SUCCESS', 'FAILURE', 'DENIED')", name='ck_audit_logs_valid_outcome'),
            sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='SET NULL'),
            sa.PrimaryKeyConstraint('id'),
        )
        with op.batch_alter_table('audit_logs', schema=None) as batch_op:
            batch_op.create_index(batch_op.f('ix_audit_logs_user_id'), ['user_id'], unique=False)
            batch_op.create_index(batch_op.f('ix_audit_logs_action'), ['action'], unique=False)
            batch_op.create_index(batch_op.f('ix_audit_logs_outcome'), ['outcome'], unique=False)
            batch_op.create_index(batch_op.f('ix_audit_logs_created_at'), ['created_at'], unique=False)

    # ### commands auto generated by Alembic - please adjust! ###
    op.create_table('cases',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('case_number', sa.String(length=50), nullable=False),
    sa.Column('title', sa.String(length=200), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('crime_type', sa.String(length=100), nullable=False),
    sa.Column('incident_date', sa.DateTime(), nullable=False),
    sa.Column('location', sa.String(length=255), nullable=False),
    sa.Column('police_station', sa.String(length=150), nullable=False),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('priority', sa.String(length=20), nullable=False),
    sa.Column('created_by_id', sa.Integer(), nullable=False),
    sa.Column('assigned_investigator_id', sa.Integer(), nullable=True),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.CheckConstraint("priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')", name='ck_cases_valid_priority'),
    sa.CheckConstraint("status IN ('OPEN', 'UNDER_INVESTIGATION', 'PENDING_REVIEW', 'CLOSED', 'ARCHIVED')", name='ck_cases_valid_status'),
    sa.ForeignKeyConstraint(['assigned_investigator_id'], ['users.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['created_by_id'], ['users.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('cases', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_cases_assigned_investigator_id'), ['assigned_investigator_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_cases_case_number'), ['case_number'], unique=True)
        batch_op.create_index(batch_op.f('ix_cases_crime_type'), ['crime_type'], unique=False)
        batch_op.create_index(batch_op.f('ix_cases_status'), ['status'], unique=False)

    op.create_table('suspects',
    sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
    sa.Column('suspect_code', sa.String(length=50), nullable=False),
    sa.Column('case_id', sa.Integer(), nullable=False),
    sa.Column('full_name', sa.String(length=120), nullable=False),
    sa.Column('alias', sa.String(length=100), nullable=True),
    sa.Column('date_of_birth', sa.Date(), nullable=True),
    sa.Column('gender', sa.String(length=30), nullable=True),
    sa.Column('contact_info', sa.String(length=150), nullable=True),
    sa.Column('address', sa.Text(), nullable=True),
    sa.Column('national_id_or_ref', sa.String(length=80), nullable=True),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('notes', sa.Text(), nullable=True),
    sa.Column('is_archived', sa.Boolean(), nullable=False),
    sa.Column('recorded_by_id', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.CheckConstraint("status IN ('PERSON_OF_INTEREST', 'DETAINED', 'CHARGED', 'CLEARED', 'AT_LARGE')", name='ck_suspects_valid_status'),
    sa.ForeignKeyConstraint(['case_id'], ['cases.id'], ondelete='RESTRICT'),
    sa.ForeignKeyConstraint(['recorded_by_id'], ['users.id'], ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('suspects', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_suspects_case_id'), ['case_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_suspects_full_name'), ['full_name'], unique=False)
        batch_op.create_index(batch_op.f('ix_suspects_suspect_code'), ['suspect_code'], unique=True)

    # ### end Alembic commands ###


def downgrade():
    # ### commands auto generated by Alembic - please adjust! ###
    with op.batch_alter_table('suspects', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_suspects_suspect_code'))
        batch_op.drop_index(batch_op.f('ix_suspects_full_name'))
        batch_op.drop_index(batch_op.f('ix_suspects_case_id'))

    op.drop_table('suspects')
    with op.batch_alter_table('cases', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_cases_status'))
        batch_op.drop_index(batch_op.f('ix_cases_crime_type'))
        batch_op.drop_index(batch_op.f('ix_cases_case_number'))
        batch_op.drop_index(batch_op.f('ix_cases_assigned_investigator_id'))

    op.drop_table('cases')
    # ### end Alembic commands ###
