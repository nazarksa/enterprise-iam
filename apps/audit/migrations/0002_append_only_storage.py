from django.db import migrations

FORWARD_SQL = """
CREATE FUNCTION iam_reject_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = '23514',
        MESSAGE = 'Audit events are append-only; retention requires privileged maintenance';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER iam_audit_append_only
BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_auditevent
FOR EACH STATEMENT EXECUTE FUNCTION iam_reject_audit_mutation();
ALTER TABLE audit_auditevent ENABLE ALWAYS TRIGGER iam_audit_append_only;
"""

REVERSE_SQL = """
DROP TRIGGER iam_audit_append_only ON audit_auditevent;
DROP FUNCTION iam_reject_audit_mutation();
"""


class Migration(migrations.Migration):
    dependencies = [("audit", "0001_initial")]

    operations = [migrations.RunSQL(FORWARD_SQL, REVERSE_SQL)]