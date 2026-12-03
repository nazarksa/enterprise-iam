from typing import Any

from apps.core.context import request_id_context
from apps.users.models import User

from .models import AuditEvent


def record_event(
    *,
    event_type: str,
    resource_type: str,
    resource_id: str = "",
    actor: User | None = None,
    organization_id: Any = None,
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    event = AuditEvent(
        actor=actor,
        organization_id=organization_id,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
        request_id=request_id_context.get(),
        metadata=metadata or {},
    )
    event.save()
    return event
