from pathlib import Path

from crypto.key_exchange import generate_key_pair, serialize_public_key
from models.trusted_keys import TrustedKeysStore


def _public_key_pem() -> bytes:
    _, public_key = generate_key_pair()
    return serialize_public_key(public_key)


def test_trust_store_marks_new_and_trusted_keys(tmp_path: Path) -> None:
    store = TrustedKeysStore(tmp_path / "trusted_keys.json")
    key_path = tmp_path / "receiver_public.pem"
    public_key_pem = _public_key_pem()
    key_path.write_bytes(public_key_pem)

    status, fingerprint = store.check_public_key(str(key_path), public_key_pem)
    assert status == "new"
    assert fingerprint

    store.trust_public_key(str(key_path), public_key_pem, label="Receiver")
    status, fingerprint_again = store.check_public_key(str(key_path), public_key_pem)
    assert status == "trusted"
    assert fingerprint == fingerprint_again


def test_trust_store_detects_mismatch(tmp_path: Path) -> None:
    store = TrustedKeysStore(tmp_path / "trusted_keys.json")
    key_path = tmp_path / "receiver_public.pem"
    first_key = _public_key_pem()
    second_key = _public_key_pem()

    store.trust_public_key(str(key_path), first_key)
    status, _ = store.check_public_key(str(key_path), second_key)

    assert status == "mismatch"


def test_trust_store_remove_key(tmp_path: Path) -> None:
    store = TrustedKeysStore(tmp_path / "trusted_keys.json")
    key_path = tmp_path / "receiver_public.pem"
    public_key_pem = _public_key_pem()

    store.trust_public_key(str(key_path), public_key_pem)
    assert store.get_record(str(key_path)) is not None

    store.remove_trusted_key(str(key_path))
    assert store.get_record(str(key_path)) is None
