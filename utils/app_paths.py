from pathlib import Path


def get_app_data_dir() -> Path:
    app_dir = Path.home() / ".securesend"
    app_dir.mkdir(parents=True, exist_ok=True)
    return app_dir


def get_trusted_keys_path() -> Path:
    return get_app_data_dir() / "trusted_keys.json"
