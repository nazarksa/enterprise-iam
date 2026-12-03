from typing import Any

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError
from rest_framework.exceptions import APIException
from rest_framework.exceptions import ValidationError as ApiValidationError
from rest_framework.views import exception_handler

from apps.core.context import request_id_context


def api_exception_handler(exc: Exception, context: dict[str, Any]) -> Any:
    if isinstance(exc, DjangoValidationError):
        exc = ApiValidationError("Invalid request values.")
    if isinstance(exc, IntegrityError):
        exc = ApiValidationError("The operation conflicts with an existing record.")
    response = exception_handler(exc, context)
    if response is None:
        return response
    if isinstance(exc, APIException):
        code = str(exc.default_code)
    else:
        code = "request_error"
    message = "Request could not be completed."
    if response.status_code == 400:
        message = "Request validation failed."
    elif response.status_code == 401:
        message = "Authentication is required."
    elif response.status_code == 403:
        message = "The requested operation is not permitted."
    elif response.status_code == 404:
        message = "The requested resource was not found."
    response.data = {
        "error": {"code": code, "message": message, "request_id": request_id_context.get()}
    }
    return response
