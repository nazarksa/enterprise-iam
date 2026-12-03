import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from enterprise_iam.settings import secret

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class SettingsSecurityTests(TestCase):
    def test_secret_file_injection_reads_value_without_logging_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            secret_path = Path(directory) / "django-secret"
            secret_path.write_text("file-secret-value", encoding="utf-8")
            with patch.dict(os.environ, {"DJANGO_SECRET_KEY_FILE": str(secret_path)}):
                self.assertEqual(secret("DJANGO_SECRET_KEY", required=True), "file-secret-value")

    def test_production_settings_reject_missing_secret(self) -> None:
        result = self._load_production_settings(secret_value="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("DJANGO_SECRET_KEY must be provided", result.stderr)

    def test_production_settings_reject_weak_secret(self) -> None:
        result = self._load_production_settings(secret_value="x" * 49)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("at least 50 characters", result.stderr)

    @staticmethod
    def _load_production_settings(secret_value: str) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment.update(
            {
                "DJANGO_ENV": "production",
                "DJANGO_SETTINGS_MODULE": "enterprise_iam.settings_production",
                "DJANGO_DEBUG": "false",
                "DJANGO_SECRET_KEY": secret_value,
                "DJANGO_ALLOWED_HOSTS": "iam.example.test",
                "DATABASE_URL": "postgresql://iam:iam@127.0.0.1:5432/enterprise_iam",
            }
        )
        environment.pop("DJANGO_SECRET_KEY_FILE", None)
        return subprocess.run(
            [sys.executable, "-c", "import enterprise_iam.settings_production"],
            cwd=PROJECT_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
