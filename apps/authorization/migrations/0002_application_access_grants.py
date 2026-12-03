from django.db import migrations


def grant_application_access(apps, schema_editor):
    Role = apps.get_model("authorization", "Role")
    RolePermission = apps.get_model("authorization", "RolePermission")
    Permission = apps.get_model("authorization", "Permission")
    db_alias = schema_editor.connection.alias
    permission = Permission.objects.using(db_alias).get(code="applications.access")
    for role_code in ("org_owner", "org_admin", "application_admin"):
        role = Role.objects.using(db_alias).get(code=role_code, organization__isnull=True)
        RolePermission.objects.using(db_alias).get_or_create(role=role, permission=permission)


def revoke_application_access(apps, schema_editor):
    Role = apps.get_model("authorization", "Role")
    RolePermission = apps.get_model("authorization", "RolePermission")
    db_alias = schema_editor.connection.alias
    RolePermission.objects.using(db_alias).filter(
        role__code__in=("org_owner", "org_admin", "application_admin"),
        role__organization__isnull=True,
        permission__code="applications.access",
    ).delete()


class Migration(migrations.Migration):
    dependencies = [("authorization", "0001_initial")]

    operations = [migrations.RunPython(grant_application_access, revoke_application_access)]