from pathlib import Path

from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from crypto.key_auth import fingerprint_private_key, fingerprint_public_key
from crypto.key_exchange import generate_key_pair, serialize_private_key, serialize_public_key
from models.trusted_keys import TrustedKeysStore
from utils.file_io import read_bytes, write_bytes


class KeyManagerDialog(QDialog):
    def __init__(
        self,
        trusted_keys_store: TrustedKeysStore,
        local_private_key_path: str = "",
        receiver_public_key_path: str = "",
        mode: str = "both",
        window_title: str = "Manage Shared Keys",
        accept_button_text: str = "Use Selected Keys",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(window_title)
        self.resize(720, 480)

        self.trusted_keys_store = trusted_keys_store
        self.local_private_key_path = local_private_key_path
        self.receiver_public_key_path = receiver_public_key_path
        self.mode = mode
        self.accept_button_text = accept_button_text

        self.local_private_edit = QLineEdit(local_private_key_path)
        self.receiver_public_edit = QLineEdit(receiver_public_key_path)
        self.local_private_edit.setReadOnly(True)
        self.receiver_public_edit.setReadOnly(True)

        self.local_fingerprint_label = QLabel("-")
        self.receiver_fingerprint_label = QLabel("-")
        self.trusted_keys_list = QListWidget()
        self.trusted_keys_list.currentItemChanged.connect(self._select_trusted_key)

        layout = QVBoxLayout(self)
        if self.mode in ("both", "private_only"):
            layout.addWidget(self._build_local_key_group())
        if self.mode in ("both", "public_only"):
            layout.addWidget(self._build_receiver_key_group())
            layout.addWidget(self._build_trusted_keys_group())
        layout.addWidget(self._build_actions())

        if self.mode in ("both", "private_only"):
            self._refresh_local_fingerprint()
        if self.mode in ("both", "public_only"):
            self._refresh_receiver_fingerprint()
            self._refresh_trusted_keys()

    def _build_local_key_group(self) -> QGroupBox:
        group = QGroupBox("Local Private Key")
        layout = QFormLayout(group)
        row = self._build_file_row(
            self.local_private_edit,
            ("Browse", self._browse_local_private_key),
            ("Generate", self._generate_local_key_pair),
        )
        layout.addRow("Private key", row)
        layout.addRow("Fingerprint", self.local_fingerprint_label)
        return group

    def _build_receiver_key_group(self) -> QGroupBox:
        group = QGroupBox("Receiver Public Key")
        layout = QFormLayout(group)
        row = self._build_file_row(
            self.receiver_public_edit,
            ("Browse", self._browse_receiver_public_key),
        )
        layout.addRow("Public key", row)
        layout.addRow("Fingerprint", self.receiver_fingerprint_label)
        return group

    def _build_trusted_keys_group(self) -> QGroupBox:
        group = QGroupBox("Trusted Receiver Keys")
        layout = QVBoxLayout(group)
        layout.addWidget(self.trusted_keys_list)

        controls = QWidget()
        controls_layout = QHBoxLayout(controls)
        controls_layout.setContentsMargins(0, 0, 0, 0)

        refresh_button = QPushButton("Refresh")
        refresh_button.clicked.connect(self._refresh_trusted_keys)
        remove_button = QPushButton("Remove Selected")
        remove_button.clicked.connect(self._remove_selected_trusted_key)

        controls_layout.addWidget(refresh_button)
        controls_layout.addWidget(remove_button)
        layout.addWidget(controls)
        return group

    def _build_actions(self) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)

        save_button = QPushButton(self.accept_button_text)
        save_button.clicked.connect(self.accept)
        cancel_button = QPushButton("Cancel")
        cancel_button.clicked.connect(self.reject)

        layout.addStretch(1)
        layout.addWidget(save_button)
        layout.addWidget(cancel_button)
        return container

    def _build_file_row(self, line_edit: QLineEdit, *buttons: tuple[str, object]) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(line_edit)
        for label, handler in buttons:
            button = QPushButton(label)
            button.clicked.connect(handler)
            layout.addWidget(button)
        return container

    def _browse_local_private_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Private Key", "", "PEM Files (*.pem)")
        if not path:
            return
        self.local_private_key_path = path
        self.local_private_edit.setText(path)
        self._refresh_local_fingerprint()

    def _generate_local_key_pair(self) -> None:
        private_path, _ = QFileDialog.getSaveFileName(self, "Save Private Key", "receiver_private.pem", "PEM Files (*.pem)")
        if not private_path:
            return

        private_key, public_key = generate_key_pair()
        public_path = str(Path(private_path).with_name(f"{Path(private_path).stem}_public.pem"))

        write_bytes(private_path, serialize_private_key(private_key))
        write_bytes(public_path, serialize_public_key(public_key))

        self.local_private_key_path = private_path
        self.local_private_edit.setText(private_path)
        self._refresh_local_fingerprint()

        QMessageBox.information(
            self,
            "Keys Generated",
            f"Private key saved to:\n{private_path}\n\nPublic key saved to:\n{public_path}",
        )

    def _browse_receiver_public_key(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Receiver Public Key", "", "PEM Files (*.pem)")
        if not path:
            return

        public_key_pem = read_bytes(path)
        status, fingerprint = self.trusted_keys_store.check_public_key(path, public_key_pem)
        if status == "new":
            choice = QMessageBox.question(
                self,
                "Trust New Key",
                f"This receiver key is new.\n\nFingerprint:\n{fingerprint}\n\nTrust and store it for future use?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Yes,
            )
            if choice == QMessageBox.StandardButton.Cancel:
                return
            if choice == QMessageBox.StandardButton.Yes:
                self.trusted_keys_store.trust_public_key(path, public_key_pem)
                self._refresh_trusted_keys()
        elif status == "mismatch":
            QMessageBox.warning(
                self,
                "Trusted Key Mismatch",
                "The selected public key does not match the previously trusted fingerprint for this path.\n"
                "Remove the old trusted key entry before using the new key.",
            )
            return

        self.receiver_public_key_path = path
        self.receiver_public_edit.setText(path)
        self.receiver_fingerprint_label.setText(fingerprint)

    def _refresh_local_fingerprint(self) -> None:
        if not self.local_private_key_path:
            self.local_fingerprint_label.setText("-")
            return

        try:
            self.local_fingerprint_label.setText(fingerprint_private_key(read_bytes(self.local_private_key_path)))
        except Exception as error:
            self.local_fingerprint_label.setText(f"Invalid private key: {error}")

    def _refresh_receiver_fingerprint(self) -> None:
        if not self.receiver_public_key_path:
            self.receiver_fingerprint_label.setText("-")
            return

        try:
            self.receiver_fingerprint_label.setText(fingerprint_public_key(read_bytes(self.receiver_public_key_path)))
        except Exception as error:
            self.receiver_fingerprint_label.setText(f"Invalid public key: {error}")

    def _refresh_trusted_keys(self) -> None:
        self.trusted_keys_list.clear()
        for record in self.trusted_keys_store.list_records():
            display_text = f"{record.label} | {record.fingerprint}"
            self.trusted_keys_list.addItem(display_text)

        for index, record in enumerate(self.trusted_keys_store.list_records()):
            item = self.trusted_keys_list.item(index)
            item.setToolTip(record.path)
            item.setData(256, record.path)
            if record.path == self.receiver_public_key_path:
                self.trusted_keys_list.setCurrentItem(item)

    def _select_trusted_key(self, current_item, previous_item) -> None:
        del previous_item
        if current_item is None:
            return

        path = current_item.data(256)
        if not path:
            return

        self.receiver_public_key_path = path
        self.receiver_public_edit.setText(path)
        self._refresh_receiver_fingerprint()

    def _remove_selected_trusted_key(self) -> None:
        current_item = self.trusted_keys_list.currentItem()
        if current_item is None:
            return

        path = current_item.data(256)
        self.trusted_keys_store.remove_trusted_key(path)
        if path == self.receiver_public_key_path:
            self.receiver_public_key_path = ""
            self.receiver_public_edit.clear()
            self._refresh_receiver_fingerprint()
        self._refresh_trusted_keys()
