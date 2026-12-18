"""enforce unfinalized policy decision inserts

Revision ID: 32e5d218418c
Revises: 2a694d9da613
Create Date: 2026-11-14 22:22:05.235157
"""

from typing import Sequence, Union

from alembic import op


# revision identifiers, used by Alembic.
revision: str = "32e5d218418c"
down_revision: Union[str, Sequence[str], None] = "2a694d9da613"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Require policy decisions to begin unfinalized."""

    op.execute("""
        CREATE FUNCTION securesphere_guard_policy_decision_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF NEW.finalized_at IS NOT NULL THEN
                RAISE EXCEPTION
                    'New policy decisions must start unfinalized';
            END IF;

            RETURN NEW;
        END;
        $$;
    """)

    op.execute("""
        CREATE TRIGGER trg_policy_decisions_insert_guard
        BEFORE INSERT ON policy_decisions
        FOR EACH ROW
        EXECUTE FUNCTION securesphere_guard_policy_decision_insert();
    """)


def downgrade() -> None:
    """Remove the policy decision insert guard."""

    op.execute("""
        DROP TRIGGER IF EXISTS trg_policy_decisions_insert_guard
        ON policy_decisions;
    """)

    op.execute("""
        DROP FUNCTION IF EXISTS securesphere_guard_policy_decision_insert();
    """)
