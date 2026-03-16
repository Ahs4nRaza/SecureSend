from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from services.secure_transfer import (
    SUPPORTED_SECRET_SUFFIXES,
    restore_package_to_image,
    save_secure_package,
)


class StandardTab(QWidget):
    def __init__(self, main_window) -> None:
        super().__init__()
        self.main_window = main_window

        self.decrypt_private_edit = QLineEdit()
        self.encrypt_receiver_public_edit = QLineEdit()
        self.secret_image_edit = QLineEdit()
        self.package_output_edit = QLineEdit()
        self.package_input_edit = QLineEdit()
        self.restore_output_edit = QLineEdit()
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)

        layout = QVBoxLayout(self)
        workflow_tabs = QTabWidget()
        workflow_tabs.addTab(self._build_encrypt_page(), "Encrypt")
        workflow_tabs.addTab(self._build_decrypt_page(), "Decrypt")
        layout.addWidget(workflow_tabs)
        layout.addWidget(QLabel("Activity Log"))
        layout.addWidget(self.log_output)

    def _build_encrypt_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._build_encrypt_key_box())
        layout.addWidget(self._build_encrypt_box())
        layout.addStretch(1)
        return page

    def _build_decrypt_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._build_decrypt_key_box())
        layout.addWidget(self._build_decrypt_box())
        layout.addStretch(1)
        return page

    def _build_encrypt_key_box(self) -> QGroupBox:
        box = QGroupBox("Encryption Key")
        layout = QFormLayout(box)

        self.encrypt_receiver_public_edit.setReadOnly(True)
        manage_button = QPushButton("Select Recipient Public Key")
        manage_button.clicked.connect(self.main_window.open_public_key_manager)

        layout.addRow("Recipient public key", self.encrypt_receiver_public_edit)
        layout.addRow("", manage_button)
        return box

    def _build_decrypt_key_box(self) -> QGroupBox:
        box = QGroupBox("Decryption Key")
        layout = QFormLayout(box)

        self.decrypt_private_edit.setReadOnly(True)
        manage_button = QPushButton("Select My Private Key")
        manage_button.clicked.connect(self.main_window.open_private_key_manager)

        layout.addRow("My private key", self.decrypt_private_edit)
        layout.addRow("", manage_button)
        return box

    def _build_encrypt_box(self) -> QGroupBox:
        box = QGroupBox("Encrypt Image")
        layout = QFormLayout(box)

        image_row = self._build_file_row(self.secret_image_edit, self._browse_secret_image)
        output_row = self._build_file_row(self.package_output_edit, self._browse_package_output)

        encrypt_button = QPushButton("Encrypt and Save Encrypted File")
        encrypt_button.clicked.connect(self._encrypt_image)

        layout.addRow("Secret image", image_row)
        layout.addRow("Encrypted file output", output_row)
        layout.addRow("", encrypt_button)
        return box

    def _build_decrypt_box(self) -> QGroupBox:
        box = QGroupBox("Decrypt Encrypted File")
        layout = QFormLayout(box)

        package_row = self._build_file_row(self.package_input_edit, self._browse_package_input)
        restore_row = self._build_file_row(self.restore_output_edit, self._browse_restore_output)

        decrypt_button = QPushButton("Decrypt and Restore Image")
        decrypt_button.clicked.connect(self._decrypt_package)

        layout.addRow("Encrypted file", package_row)
        layout.addRow("Restored image output", restore_row)
        layout.addRow("", decrypt_button)
        return box

    def _build_file_row(self, line_edit: QLineEdit, browse_handler) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        button = QPushButton("Browse")
        button.clicked.connect(browse_handler)
        layout.addWidget(line_edit)
        layout.addWidget(button)
        return container

    def _browse_secret_image(self) -> None:
        suffixes = " ".join(f"*{suffix}" for suffix in sorted(SUPPORTED_SECRET_SUFFIXES))
        path, _ = QFileDialog.getOpenFileName(self, "Select Secret Image", "", f"Images ({suffixes})")
        if path:
            self.secret_image_edit.setText(path)
            default_output = str(Path(path).with_suffix(".ssimg"))
            self.package_output_edit.setText(default_output)

    def _browse_package_output(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Encrypted File", "", "SecureSend Encrypted File (*.ssimg)")
        if path:
            if not path.lower().endswith(".ssimg"):
                path = f"{path}.ssimg"
            self.package_output_edit.setText(path)

    def _browse_package_input(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Encrypted File", "", "SecureSend Encrypted File (*.ssimg)")
        if path:
            self.package_input_edit.setText(path)

    def _browse_restore_output(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Restored Image")
        if path:
            self.restore_output_edit.setText(path)

    def _encrypt_image(self) -> None:
        try:
            package = save_secure_package(
                self.secret_image_edit.text().strip(),
                self.encrypt_receiver_public_edit.text().strip(),
                self.package_output_edit.text().strip(),
            )
            self._log("Encrypted file created successfully.")
            self._log(f"Original name: {package.original_name}")
            self._log(f"SHA-256: {package.original_sha256}")
        except Exception as error:
            self._log(f"Encryption failed: {error}")

    def _decrypt_package(self) -> None:
        try:
            package, restored_hash = restore_package_to_image(
                self.package_input_edit.text().strip(),
                self.decrypt_private_edit.text().strip(),
                self.restore_output_edit.text().strip(),
            )
            hash_match = restored_hash == package.original_sha256
            self._log("Encrypted file decrypted successfully.")
            self._log(f"Expected SHA-256: {package.original_sha256}")
            self._log(f"Restored SHA-256: {restored_hash}")
            self._log(f"Hash match: {'YES' if hash_match else 'NO'}")
        except Exception as error:
            message = str(error) or error.__class__.__name__
            self._log(f"Decryption failed: {message}")

    def _log(self, message: str) -> None:
        self.log_output.append(message)

    def apply_action_keys(self, decrypt_private_key_path: str, encrypt_receiver_public_key_path: str) -> None:
        self.decrypt_private_edit.setText(decrypt_private_key_path)
        self.encrypt_receiver_public_edit.setText(encrypt_receiver_public_key_path)
