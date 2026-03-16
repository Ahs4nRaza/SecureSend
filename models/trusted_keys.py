import json
from dataclasses import asdict, dataclass
from pathlib import Path

from crypto.key_auth import fingerprint_public_key


def canonicalize_key_path(path: str) -> str:
    return str(Path(path).expanduser().resolve())


@dataclass(slots=True)
class TrustedKeyRecord:
    label: str
    path: str
    fingerprint: str


class TrustedKeysStore:
    def __init__(self, storage_path: Path) -> None:
        self.storage_path = storage_path
        self._records: dict[str, TrustedKeyRecord] = {}
        self._load()

    def _load(self) -> None:
        if not self.storage_path.exists():
            self._records = {}
            return

        raw_data = json.loads(self.storage_path.read_text(encoding="utf-8"))
        self._records = {
            record["path"]: TrustedKeyRecord(**record)
            for record in raw_data.get("trusted_keys", [])
        }

    def _save(self) -> None:
        payload = {"trusted_keys": [asdict(record) for record in self.list_records()]}
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        self.storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def list_records(self) -> list[TrustedKeyRecord]:
        return sorted(self._records.values(), key=lambda item: item.label.lower())

    def get_record(self, path: str) -> TrustedKeyRecord | None:
        return self._records.get(canonicalize_key_path(path))

    def check_public_key(self, path: str, public_key_pem: bytes) -> tuple[str, str]:
        canonical_path = canonicalize_key_path(path)
        fingerprint = fingerprint_public_key(public_key_pem)
        record = self._records.get(canonical_path)
        if record is None:
            return "new", fingerprint
        if record.fingerprint != fingerprint:
            return "mismatch", fingerprint
        return "trusted", fingerprint

    def trust_public_key(self, path: str, public_key_pem: bytes, label: str | None = None) -> TrustedKeyRecord:
        canonical_path = canonicalize_key_path(path)
        record = TrustedKeyRecord(
            label=label or Path(path).name,
            path=canonical_path,
            fingerprint=fingerprint_public_key(public_key_pem),
        )
        self._records[canonical_path] = record
        self._save()
        return record

    def remove_trusted_key(self, path: str) -> None:
        self._records.pop(canonicalize_key_path(path), None)
        self._save()
