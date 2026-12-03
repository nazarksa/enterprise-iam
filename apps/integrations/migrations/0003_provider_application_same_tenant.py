from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("integrations", "0002_initial")]

    operations = [
        migrations.RunSQL(
            sql=(
                "ALTER TABLE integrations_identityprovider "
                "ADD CONSTRAINT idp_app_same_org_fk "
                "FOREIGN KEY (application_id, organization_id) "
                "REFERENCES integrations_application (id, organization_id) "
                "DEFERRABLE INITIALLY IMMEDIATE"
            ),
            reverse_sql=(
                "ALTER TABLE integrations_identityprovider "
                "DROP CONSTRAINT idp_app_same_org_fk"
            ),
        )
    ]