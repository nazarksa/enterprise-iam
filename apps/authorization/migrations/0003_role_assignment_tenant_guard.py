from django.db import migrations


FORWARD_SQL = """
CREATE OR REPLACE FUNCTION iam_validate_role_assignment_tenant()
RETURNS trigger AS $$
DECLARE
    assignment_scope text;
    role_organization_id uuid;
    membership_organization_id uuid;
    membership_user_id uuid;
    application_organization_id uuid;
BEGIN
    SELECT scope, organization_id
      INTO assignment_scope, role_organization_id
      FROM authorization_role
     WHERE id = NEW.role_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Role does not exist';
    END IF;

    IF assignment_scope = 'platform' THEN
        IF NEW.organization_id IS NOT NULL OR NEW.membership_id IS NOT NULL
           OR NEW.application_id IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Platform role cannot be tenant-scoped';
        END IF;
    ELSIF assignment_scope = 'organization' THEN
        IF NEW.organization_id IS NULL OR NEW.membership_id IS NULL
           OR NEW.application_id IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Organization role scope is invalid';
        END IF;
    ELSIF assignment_scope = 'application' THEN
        IF NEW.organization_id IS NULL OR NEW.membership_id IS NULL
           OR NEW.application_id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Application role scope is invalid';
        END IF;
    ELSE
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Role scope is invalid';
    END IF;

    IF role_organization_id IS NOT NULL
       AND role_organization_id IS DISTINCT FROM NEW.organization_id THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Role belongs to another organization';
    END IF;

    IF NEW.membership_id IS NOT NULL THEN
        SELECT organization_id, user_id
          INTO membership_organization_id, membership_user_id
          FROM organizations_organizationmembership
         WHERE id = NEW.membership_id;
        IF NOT FOUND OR membership_organization_id IS DISTINCT FROM NEW.organization_id
           OR membership_user_id IS DISTINCT FROM NEW.user_id THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Membership tenant or user mismatch';
        END IF;
    END IF;

    IF NEW.application_id IS NOT NULL THEN
        SELECT organization_id
          INTO application_organization_id
          FROM integrations_application
         WHERE id = NEW.application_id;
        IF NOT FOUND OR application_organization_id IS DISTINCT FROM NEW.organization_id THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Application belongs to another organization';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER iam_role_assignment_tenant_guard
BEFORE INSERT OR UPDATE OF role_id, user_id, organization_id, membership_id, application_id
ON authorization_roleassignment
FOR EACH ROW EXECUTE FUNCTION iam_validate_role_assignment_tenant();
"""

REVERSE_SQL = """
DROP TRIGGER IF EXISTS iam_role_assignment_tenant_guard ON authorization_roleassignment;
DROP FUNCTION IF EXISTS iam_validate_role_assignment_tenant();
"""


class Migration(migrations.Migration):
    dependencies = [("authorization", "0002_application_access_grants")]

    operations = [migrations.RunSQL(FORWARD_SQL, REVERSE_SQL)]