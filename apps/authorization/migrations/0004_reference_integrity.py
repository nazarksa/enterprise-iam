from django.db import migrations, models

# These database-only keys/snapshots support composite FKs across app boundaries.
# A lookup trigger alone cannot protect reference-side writes or concurrent writes.
# FKs bind the snapshots to the actual reference keys and take PostgreSQL RI locks.
FORWARD_SQL = """
ALTER TABLE organizations_organizationmembership
    ADD CONSTRAINT iam_membership_identity_uniq UNIQUE (id, organization_id, user_id);

ALTER TABLE authorization_role
    ADD COLUMN iam_organization_key text GENERATED ALWAYS AS
        (COALESCE(organization_id::text, 'global')) STORED,
    ADD CONSTRAINT iam_role_id_scope_uniq UNIQUE (id, scope),
    ADD CONSTRAINT iam_role_identity_uniq UNIQUE (id, scope, iam_organization_key);
ALTER TABLE authorization_permission
    ADD CONSTRAINT iam_permission_id_scope_uniq UNIQUE (id, scope);

ALTER TABLE authorization_roleassignment
    ADD COLUMN iam_scope text GENERATED ALWAYS AS
        (CASE WHEN organization_id IS NULL THEN 'platform'
              WHEN application_id IS NULL THEN 'organization'
              ELSE 'application' END) STORED,
    ADD COLUMN iam_role_organization_key text;
UPDATE authorization_roleassignment AS assignment
   SET iam_role_organization_key = role.iam_organization_key
  FROM authorization_role AS role WHERE role.id = assignment.role_id;
ALTER TABLE authorization_roleassignment
    ALTER COLUMN iam_role_organization_key SET NOT NULL,
    ADD CONSTRAINT iam_assignment_role_org_check CHECK
        (iam_role_organization_key = 'global' OR
         (organization_id IS NOT NULL AND iam_role_organization_key = organization_id::text)),
    ADD CONSTRAINT iam_assignment_membership_fk
        FOREIGN KEY (membership_id, organization_id, user_id)
        REFERENCES organizations_organizationmembership (id, organization_id, user_id),
    ADD CONSTRAINT iam_assignment_application_fk
        FOREIGN KEY (application_id, organization_id)
        REFERENCES integrations_application (id, organization_id),
    ADD CONSTRAINT iam_assignment_role_fk
        FOREIGN KEY (role_id, iam_scope, iam_role_organization_key)
        REFERENCES authorization_role (id, scope, iam_organization_key);

CREATE FUNCTION iam_assignment_reference_keys() RETURNS trigger AS $$
BEGIN
    SELECT iam_organization_key INTO NEW.iam_role_organization_key
      FROM authorization_role WHERE id = NEW.role_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'Role does not exist';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER iam_assignment_reference_keys
BEFORE INSERT OR UPDATE ON authorization_roleassignment
FOR EACH ROW EXECUTE FUNCTION iam_assignment_reference_keys();

ALTER TABLE authorization_rolepermission
    ADD COLUMN iam_role_scope varchar(16),
    ADD COLUMN iam_permission_scope varchar(16);
UPDATE authorization_rolepermission AS grant_row
   SET iam_role_scope = role.scope, iam_permission_scope = permission.scope
  FROM authorization_role AS role, authorization_permission AS permission
 WHERE role.id = grant_row.role_id AND permission.id = grant_row.permission_id;
ALTER TABLE authorization_rolepermission
    ALTER COLUMN iam_role_scope SET NOT NULL,
    ALTER COLUMN iam_permission_scope SET NOT NULL,
    ADD CONSTRAINT iam_grant_scope_check CHECK
        ((iam_role_scope = 'platform' AND iam_permission_scope = 'platform') OR
         (iam_role_scope = 'organization' AND
          iam_permission_scope IN ('organization', 'application')) OR
         (iam_role_scope = 'application' AND iam_permission_scope = 'application')),
    ADD CONSTRAINT iam_grant_role_fk FOREIGN KEY (role_id, iam_role_scope)
        REFERENCES authorization_role (id, scope),
    ADD CONSTRAINT iam_grant_permission_fk FOREIGN KEY (permission_id, iam_permission_scope)
        REFERENCES authorization_permission (id, scope);

CREATE FUNCTION iam_grant_reference_keys() RETURNS trigger AS $$
BEGIN
    SELECT scope INTO NEW.iam_role_scope FROM authorization_role WHERE id = NEW.role_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'Role does not exist';
    END IF;
    SELECT scope INTO NEW.iam_permission_scope
      FROM authorization_permission WHERE id = NEW.permission_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'Permission does not exist';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER iam_grant_reference_keys
BEFORE INSERT OR UPDATE ON authorization_rolepermission
FOR EACH ROW EXECUTE FUNCTION iam_grant_reference_keys();
"""

REVERSE_SQL = """
DROP TRIGGER iam_grant_reference_keys ON authorization_rolepermission;
DROP FUNCTION iam_grant_reference_keys();
ALTER TABLE authorization_rolepermission
    DROP CONSTRAINT iam_grant_permission_fk,
    DROP CONSTRAINT iam_grant_role_fk,
    DROP CONSTRAINT iam_grant_scope_check,
    DROP COLUMN iam_permission_scope,
    DROP COLUMN iam_role_scope;
DROP TRIGGER iam_assignment_reference_keys ON authorization_roleassignment;
DROP FUNCTION iam_assignment_reference_keys();
ALTER TABLE authorization_roleassignment
    DROP CONSTRAINT iam_assignment_role_fk,
    DROP CONSTRAINT iam_assignment_application_fk,
    DROP CONSTRAINT iam_assignment_membership_fk,
    DROP CONSTRAINT iam_assignment_role_org_check,
    DROP COLUMN iam_role_organization_key,
    DROP COLUMN iam_scope;
ALTER TABLE authorization_permission DROP CONSTRAINT iam_permission_id_scope_uniq;
ALTER TABLE authorization_role
    DROP CONSTRAINT iam_role_identity_uniq,
    DROP CONSTRAINT iam_role_id_scope_uniq,
    DROP COLUMN iam_organization_key;
ALTER TABLE organizations_organizationmembership DROP CONSTRAINT iam_membership_identity_uniq;
"""


class Migration(migrations.Migration):
    dependencies = [("authorization", "0003_role_assignment_tenant_guard")]

    operations = [
        migrations.AddConstraint(
            model_name="permission",
            constraint=models.CheckConstraint(
                condition=models.Q(scope__in=("platform", "organization", "application")),
                name="permission_scope_valid",
            ),
        ),
        migrations.AddConstraint(
            model_name="permission",
            constraint=models.CheckConstraint(
                condition=models.Q(scope="platform")
                | (~models.Q(code__contains="*") & ~models.Q(code__startswith="platform.")),
                name="permission_privileged_scope",
            ),
        ),
        migrations.AddConstraint(
            model_name="role",
            constraint=models.CheckConstraint(
                condition=models.Q(scope__in=("platform", "organization", "application")),
                name="role_scope_valid",
            ),
        ),
        migrations.AddConstraint(
            model_name="role",
            constraint=models.CheckConstraint(
                condition=~models.Q(scope="platform") | models.Q(organization__isnull=True),
                name="platform_role_global_only",
            ),
        ),
        migrations.RunSQL(FORWARD_SQL, REVERSE_SQL),
    ]