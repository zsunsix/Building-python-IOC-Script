"""Fase 4: tenants, casos, ações de resposta e hunting.

Bancos existentes: todos os dados atuais vão para o tenant "default" (id 1), e os
usuários com papel admin viram superusuários da plataforma. IOCs vindos de feeds
(source preenchido e diferente de manual) ficam globais (tenant_id NULL).

Revision ID: 0002
Revises: 0001
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def _tenant_col(nullable: bool) -> sa.Column:
    return sa.Column("tenant_id", sa.Integer(), nullable=nullable)


def upgrade() -> None:
    tenants = op.create_table(
        "tenants",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("slug", sa.String(64), nullable=False),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("slug", name="uq_tenants_slug"),
    )
    op.bulk_insert(tenants, [{"id": 1, "slug": "default", "name": "Default", "created_at": datetime.now(UTC)}])
    if op.get_bind().dialect.name == "postgresql":
        # O id 1 foi inserido à mão: avança a sequência para o próximo tenant não colidir.
        op.execute("SELECT setval(pg_get_serial_sequence('tenants', 'id'), (SELECT MAX(id) FROM tenants))")

    op.create_table(
        "cases",
        sa.Column("id", sa.Integer(), primary_key=True),
        _tenant_col(False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("assignee", sa.String(64)),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name="fk_cases_tenant_id_tenants", ondelete="CASCADE"),
    )
    op.create_index("ix_cases_tenant_id", "cases", ["tenant_id"])

    op.create_table(
        "case_comments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("author", sa.String(64), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], name="fk_case_comments_case_id_cases", ondelete="CASCADE"),
    )
    op.create_index("ix_case_comments_case_id", "case_comments", ["case_id"])

    op.create_table(
        "saved_hunts",
        sa.Column("id", sa.Integer(), primary_key=True),
        _tenant_col(False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("query", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_saved_hunts_tenant_id_tenants", ondelete="CASCADE"
        ),
        sa.UniqueConstraint("tenant_id", "name", name="uq_hunt_tenant_name"),
    )
    op.create_index("ix_saved_hunts_tenant_id", "saved_hunts", ["tenant_id"])

    with op.batch_alter_table("alerts") as b:
        b.add_column(sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
        b.add_column(sa.Column("status", sa.String(16), nullable=False, server_default="new"))
        b.add_column(sa.Column("case_id", sa.Integer(), nullable=True))
        b.create_index("ix_alerts_tenant_id", ["tenant_id"])
        b.create_index("ix_alerts_case_id", ["case_id"])
        b.create_foreign_key("fk_alerts_tenant_id_tenants", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE")
        b.create_foreign_key("fk_alerts_case_id_cases", "cases", ["case_id"], ["id"], ondelete="SET NULL")

    op.create_table(
        "response_actions",
        sa.Column("id", sa.Integer(), primary_key=True),
        _tenant_col(False),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("params", sa.Text(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("requested_by", sa.String(64), nullable=False),
        sa.Column("approved_by", sa.String(64)),
        sa.Column("alert_id", sa.Integer()),
        sa.Column("case_id", sa.Integer()),
        sa.Column("result", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenants.id"], name="fk_response_actions_tenant_id_tenants", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"], ["alerts.id"], name="fk_response_actions_alert_id_alerts", ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.id"], name="fk_response_actions_case_id_cases", ondelete="SET NULL"
        ),
    )
    for col in ("tenant_id", "agent_id", "status"):
        op.create_index(f"ix_response_actions_{col}", "response_actions", [col])

    for table in ("agents", "users"):
        with op.batch_alter_table(table) as b:
            b.add_column(sa.Column("tenant_id", sa.Integer(), nullable=False, server_default="1"))
            b.create_index(f"ix_{table}_tenant_id", ["tenant_id"])
            b.create_foreign_key(f"fk_{table}_tenant_id_tenants", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE")
    with op.batch_alter_table("users") as b:
        b.add_column(sa.Column("is_superuser", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute("UPDATE users SET is_superuser = TRUE WHERE role = 'admin'")

    with op.batch_alter_table("audit_log") as b:
        b.add_column(sa.Column("tenant_id", sa.Integer(), nullable=True))
        b.create_index("ix_audit_log_tenant_id", ["tenant_id"])
        b.create_foreign_key("fk_audit_log_tenant_id_tenants", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE")
    op.execute("UPDATE audit_log SET tenant_id = 1")

    with op.batch_alter_table("iocs") as b:
        b.add_column(sa.Column("tenant_id", sa.Integer(), nullable=True))
        b.drop_constraint("uq_ioc_type_value", type_="unique")
        b.create_unique_constraint("uq_ioc_tenant_type_value", ["tenant_id", "type", "value"])
        b.create_index("ix_iocs_tenant_id", ["tenant_id"])
        b.create_foreign_key("fk_iocs_tenant_id_tenants", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE")
    # IOCs de feeds (misp, otx, taxii, sslbl:*) ficam globais; o resto vai para o tenant default.
    op.execute(
        "UPDATE iocs SET tenant_id = 1 WHERE source IS NULL OR "
        "(source NOT IN ('misp', 'otx', 'taxii') AND source NOT LIKE 'sslbl:%')"
    )


def downgrade() -> None:
    raise NotImplementedError("Downgrade da Fase 4 não é suportado: restaure um backup do banco.")
