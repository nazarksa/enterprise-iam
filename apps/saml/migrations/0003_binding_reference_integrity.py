from django.db import migrations

# Database-only snapshots preserve the original tenant/user without changing the ORM API.
# Composite FKs protect reference-side changes and acquire PostgreSQL RI locks;
# the trigger only fills snapshots and prevents retargeting an existing identity.
FORWARD_SQL = """
ALTER TABLE saml_samlconnection ADD CONSTRAINT saml_connection_tenant_key
    UNIQUE (id, organization_id);
ALTER TABLE saml_samlidentitybinding
    ADD COLUMN iam_organization_id uuid,
    ADD COLUMN iam_user_id uuid;
UPDATE saml_samlidentitybinding AS binding
   SET iam_organization_id = connection.organization_id, iam_user_id = membership.user_id
  FROM saml_samlconnection AS connection, organizations_organizationmembership AS membership
 WHERE connection.id = binding.connection_id AND membership.id = binding.membership_id;
ALTER TABLE saml_samlidentitybinding
    ALTER COLUMN iam_organization_id SET NOT NULL,
    ALTER COLUMN iam_user_id SET NOT NULL,
    ADD CONSTRAINT saml_binding_connection_tenant_fk
        FOREIGN KEY (connection_id, iam_organization_id)
        REFERENCES saml_samlconnection (id, organization_id),
    ADD CONSTRAINT saml_binding_membership_identity_fk
        FOREIGN KEY (membership_id, iam_organization_id, iam_user_id)
        REFERENCES organizations_organizationmembership (id, organization_id, user_id);

CREATE FUNCTION iam_saml_binding_reference_keys() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.connection_id, NEW.membership_id, NEW.name_id_format, NEW.subject_digest,
            NEW.iam_organization_id, NEW.iam_user_id)
           IS DISTINCT FROM
           (OLD.connection_id, OLD.membership_id, OLD.name_id_format, OLD.subject_digest,
            OLD.iam_organization_id, OLD.iam_user_id) THEN
            RAISE EXCEPTION USING ERRCODE = '23514',
                MESSAGE = 'SAML identity binding is immutable; deactivate it instead';
        END IF;
    ELSE
        SELECT organization_id INTO NEW.iam_organization_id
          FROM saml_samlconnection WHERE id = NEW.connection_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'SAML connection does not exist';
        END IF;
        SELECT user_id INTO NEW.iam_user_id
          FROM organizations_organizationmembership WHERE id = NEW.membership_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'Membership does not exist';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER iam_saml_binding_reference_keys
BEFORE INSERT OR UPDATE ON saml_samlidentitybinding
FOR EACH ROW EXECUTE FUNCTION iam_saml_binding_reference_keys();
"""

REVERSE_SQL = """
DROP TRIGGER iam_saml_binding_reference_keys ON saml_samlidentitybinding;
DROP FUNCTION iam_saml_binding_reference_keys();
ALTER TABLE saml_samlidentitybinding
    DROP CONSTRAINT saml_binding_membership_identity_fk,
    DROP CONSTRAINT saml_binding_connection_tenant_fk,
    DROP COLUMN iam_user_id,
    DROP COLUMN iam_organization_id;
ALTER TABLE saml_samlconnection DROP CONSTRAINT saml_connection_tenant_key;
"""


class Migration(migrations.Migration):
    dependencies = [
        ("saml", "0002_samlconnection_attribute_mapping_and_more"),
        ("authorization", "0004_reference_integrity"),
    ]
    operations = [migrations.RunSQL(FORWARD_SQL, REVERSE_SQL)]
