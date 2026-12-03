import importlib.util
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "init_dev_env", PROJECT_ROOT / "scripts" / "init-dev-env.py"
)
assert SPEC is not None and SPEC.loader is not None
init_dev_env = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(init_dev_env)


class DevelopmentEnvironmentTests(TestCase):
    def test_initializer_creates_host_service_urls_with_generated_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".env"
            with (
                patch.object(init_dev_env, "TEMPLATE", PROJECT_ROOT / ".env.example"),
                patch.object(init_dev_env, "TARGET", target),
            ):
                init_dev_env.main()

            values = dotenv_values(target)
            self.assertEqual(
                values["DATABASE_URL"],
                f"postgresql://{values['POSTGRES_USER']}:{values['POSTGRES_PASSWORD']}"
                f"@127.0.0.1:5432/{values['POSTGRES_DB']}",
            )
            self.assertEqual(values["REDIS_URL"], "redis://127.0.0.1:6379/0")
            self.assertEqual(values["CACHE_URL"], "redis://127.0.0.1:6379/2")
            self.assertEqual(values["CELERY_BROKER_URL"], "redis://127.0.0.1:6379/0")
            self.assertEqual(values["CELERY_RESULT_BACKEND"], "redis://127.0.0.1:6379/1")
            self.assertNotEqual(values["POSTGRES_PASSWORD"], "replace-with-random")

    def test_initializer_refuses_to_overwrite_existing_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / ".env"
            target.write_text("existing=credentials\n", encoding="utf-8")
            with (
                patch.object(init_dev_env, "TEMPLATE", PROJECT_ROOT / ".env.example"),
                patch.object(init_dev_env, "TARGET", target),
                self.assertRaises(SystemExit),
            ):
                init_dev_env.main()

            self.assertEqual(target.read_text(encoding="utf-8"), "existing=credentials\n")
