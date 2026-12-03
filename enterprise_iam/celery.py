import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "enterprise_iam.settings")

app = Celery("enterprise_iam")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()
