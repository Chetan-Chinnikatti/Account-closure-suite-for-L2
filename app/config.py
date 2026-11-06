from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from pydantic import ValidationError

from .models import AppSettings


class ConfigurationError(RuntimeError):
    pass


def _write_json_atomically(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=".config-",
        suffix=".json",
        text=True,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            temporary_path.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary_path, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


class ConfigManager:
    """Reads the shipped, non-secret API defaults (``config/api-defaults.json``).

    Credentials are never read from or written to any file; they live only in
    the in-memory credential session.
    """

    def __init__(self, defaults_path: Path | None = None) -> None:
        self.defaults_path = (
            defaults_path
            or Path(__file__).resolve().parent.parent
            / "config"
            / "api-defaults.json"
        )

    def load_defaults(self) -> dict[str, object]:
        try:
            raw = json.loads(self.defaults_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigurationError(
                f"API defaults file is invalid: {self.defaults_path}"
            ) from exc
        if not isinstance(raw, dict):
            raise ConfigurationError(
                f"API defaults file is invalid: {self.defaults_path}"
            )
        return raw


class SettingsManager:
    """Persists only non-secret settings (``AppSettings``).

    Credentials are never written here; they live only in the in-memory
    credential session.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or Path.home() / ".l2_suite" / "settings.json"

    def load(self) -> AppSettings | None:
        if not self.path.exists():
            return None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return AppSettings.model_validate(raw)
        except (OSError, json.JSONDecodeError, ValidationError) as exc:
            raise ConfigurationError(
                f"Settings file is invalid: {self.path}"
            ) from exc

    def save(self, settings: AppSettings) -> None:
        _write_json_atomically(self.path, settings.model_dump(mode="json"))
