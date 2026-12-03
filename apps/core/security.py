from collections.abc import Mapping

from django.core.exceptions import ValidationError

SENSITIVE_KEY_PARTS = {
    "password",
    "secret",
    "privatekey",
    "token",
    "credential",
    "assertion",
}


def reject_sensitive_configuration(value: object) -> None:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            normalized = "".join(character for character in str(key).lower() if character.isalnum())
            if any(part in normalized for part in SENSITIVE_KEY_PARTS):
                raise ValidationError("Sensitive values must be stored outside the database.")
            reject_sensitive_configuration(nested)
    elif isinstance(value, list):
        for nested in value:
            reject_sensitive_configuration(nested)
