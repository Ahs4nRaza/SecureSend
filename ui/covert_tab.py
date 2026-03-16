from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QTabWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from services.secure_transfer import (
    SUPPORTED_SECRET_SUFFIXES,
    estimate_cover_capacity,
    estimate_message_stego_requirements,
    estimate_stego_requirements,
    ensure_output_suffix,
    extract_and_decrypt_payload,
    hide_message_in_cover,
    hide_package_in_cover,
    validate_image_extension,
)
from utils.file_io import write_bytes


class CovertTab(QWidget):
    def __init__(self, main_window) -> None:
        super().__init__()
        self.main_window = main_window

        self.decrypt_private_edit = QLineEdit()
        self.encrypt_receiver_public_edit = QLineEdit()
        self.secret_image_edit = QLineEdit()
        self.secret_message_edit = QTextEdit()
        self.cover_image_edit = QLineEdit()
        self.stego_output_edit = QLineEdit()
        self.stego_input_edit = QLineEdit()
        self.restore_output_edit = QLineEdit()
        self.extracted_message_edit = QTextEdit()
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.extracted_message_edit.setReadOnly(True)

        self.image_mode_radio = QRadioButton("Hide image")
        self.message_mode_radio = QRadioButton("Hide message")
        self.image_mode_radio.setChecked(True)
        self.image_mode_radio.toggled.connect(self._update_payload_mode)
        self.message_mode_radio.toggled.connect(self._update_payload_mode)

        layout = QVBoxLayout(self)
        workflow_tabs = QTabWidget()
        workflow_tabs.addTab(self._build_hide_page(), "Encrypt / Hide")
        workflow_tabs.addTab(self._build_extract_page(), "Decrypt / Extract")
        layout.addWidget(workflow_tabs)
        layout.addWidget(QLabel("Activity Log"))
        layout.addWidget(self.log_output)

        self._update_payload_mode()
        self._set_extract_result_mode(None)

    def _build_hide_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._build_encrypt_key_box())
        layout.addWidget(self._build_hide_box())
        layout.addStretch(1)
        return page

    def _build_extract_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.addWidget(self._build_decrypt_key_box())
        layout.addWidget(self._build_extract_box())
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

    def _build_hide_box(self) -> QGroupBox:
        box = QGroupBox("Encrypt and Hide Payload")
        self.hide_layout = QFormLayout(box)

        mode_row = QWidget()
        mode_layout = QHBoxLayout(mode_row)
        mode_layout.setContentsMargins(0, 0, 0, 0)
        mode_layout.addWidget(self.image_mode_radio)
        mode_layout.addWidget(self.message_mode_radio)
        mode_layout.addStretch(1)

        self.secret_image_row = self._build_file_row(self.secret_image_edit, self._browse_secret_image)
        self.cover_row = self._build_file_row(self.cover_image_edit, self._browse_cover_image)
        self.output_row = self._build_file_row(self.stego_output_edit, self._browse_stego_output)

        hide_button = QPushButton("Encrypt and Hide")
        hide_button.clicked.connect(self._hide_payload)

        self.hide_layout.addRow("Payload type", mode_row)
        self.hide_layout.addRow("Secret image", self.secret_image_row)
        self.hide_layout.addRow("Secret message", self.secret_message_edit)
        self.hide_layout.addRow("Cover PNG", self.cover_row)
        self.hide_layout.addRow("Stego-image output", self.output_row)
        self.hide_layout.addRow("", hide_button)
        return box

    def _build_extract_box(self) -> QGroupBox:
        box = QGroupBox("Extract and Decrypt")
        self.extract_layout = QFormLayout(box)

        stego_row = self._build_file_row(self.stego_input_edit, self._browse_stego_input)
        self.restore_row = self._build_file_row(self.restore_output_edit, self._browse_restore_output)

        extract_button = QPushButton("Extract and Decrypt")
        extract_button.clicked.connect(self._extract_payload)

        self.extract_layout.addRow("Stego PNG", stego_row)
        self.extract_layout.addRow("Restored image output", self.restore_row)
        self.extract_layout.addRow("Extracted message", self.extracted_message_edit)
        self.extract_layout.addRow("", extract_button)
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

    def _browse_cover_image(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Cover Image", "", "PNG Images (*.png)")
        if path:
            self.cover_image_edit.setText(path)
            self.stego_output_edit.setText(path.rsplit(".", 1)[0] + "_stego.png")
            capacity = estimate_cover_capacity(path)
            self._log(f"Cover capacity: about {capacity} bytes")

    def _browse_stego_output(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Stego PNG", "", "PNG Images (*.png)")
        if path:
            if not path.lower().endswith(".png"):
                path = f"{path}.png"
            self.stego_output_edit.setText(path)

    def _browse_stego_input(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Stego PNG", "", "PNG Images (*.png)")
        if path:
            self.stego_input_edit.setText(path)

    def _browse_restore_output(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Save Restored Image")
        if path:
            self.restore_output_edit.setText(path)

    def _hide_payload(self) -> None:
        try:
            if self.image_mode_radio.isChecked():
                payload_size, capacity = estimate_stego_requirements(
                    self.secret_image_edit.text().strip(),
                    self.encrypt_receiver_public_edit.text().strip(),
                    self.cover_image_edit.text().strip(),
                )
                package = hide_package_in_cover(
                    self.secret_image_edit.text().strip(),
                    self.encrypt_receiver_public_edit.text().strip(),
                    self.cover_image_edit.text().strip(),
                    self.stego_output_edit.text().strip(),
                )
                self._log("Encrypted image payload hidden successfully.")
                self._log(f"Original name: {package.original_name}")
            else:
                payload_size, capacity = estimate_message_stego_requirements(
                    self.secret_message_edit.toPlainText(),
                    self.encrypt_receiver_public_edit.text().strip(),
                    self.cover_image_edit.text().strip(),
                )
                package = hide_message_in_cover(
                    self.secret_message_edit.toPlainText(),
                    self.encrypt_receiver_public_edit.text().strip(),
                    self.cover_image_edit.text().strip(),
                    self.stego_output_edit.text().strip(),
                )
                self._log("Encrypted message payload hidden successfully.")

            self._log(f"Payload size: {payload_size} bytes")
            self._log(f"Cover capacity: {capacity} bytes")
            self._log(f"SHA-256: {package.original_sha256}")
            self._log("Use only PNG files and avoid resizing or recompressing the stego-image.")
        except Exception as error:
            self._log(f"Hide failed: {error}")

    def _extract_payload(self) -> None:
        try:
            plaintext, package, restored_hash = extract_and_decrypt_payload(
                self.stego_input_edit.text().strip(),
                self.decrypt_private_edit.text().strip(),
            )
            hash_match = restored_hash == package.original_sha256
            self.extracted_message_edit.clear()

            if package.payload_kind == "image":
                self._set_extract_result_mode("image")
                output_path = self.restore_output_edit.text().strip()
                if not output_path:
                    raise ValueError("Restored image output is required for hidden image payloads.")
                ensure_output_suffix(output_path, SUPPORTED_SECRET_SUFFIXES, "Restored image output")
                validate_image_extension(package.original_name)
                write_bytes(output_path, plaintext)
                self._log("Hidden image extracted and restored successfully.")
                self._log(f"Original name: {package.original_name}")
            else:
                self._set_extract_result_mode("message")
                message = plaintext.decode("utf-8")
                self.extracted_message_edit.setPlainText(message)
                self._log("Hidden message extracted successfully.")

            self._log(f"Expected SHA-256: {package.original_sha256}")
            self._log(f"Restored SHA-256: {restored_hash}")
            self._log(f"Hash match: {'YES' if hash_match else 'NO'}")
        except Exception as error:
            message = str(error) or error.__class__.__name__
            self._log(f"Extract failed: {message}")

    def _update_payload_mode(self) -> None:
        image_mode = self.image_mode_radio.isChecked()
        self.hide_layout.setRowVisible(self.secret_image_row, image_mode)
        self.hide_layout.setRowVisible(self.secret_message_edit, not image_mode)
        if image_mode:
            self.secret_message_edit.setPlaceholderText("Switch to 'Hide message' to type a secret message.")
        else:
            self.secret_message_edit.setPlaceholderText("Type the secret message to hide inside the PNG.")

    def _set_extract_result_mode(self, payload_kind: str | None) -> None:
        show_image = payload_kind in (None, "image")
        show_message = payload_kind == "message"
        self.extract_layout.setRowVisible(self.restore_row, show_image)
        self.extract_layout.setRowVisible(self.extracted_message_edit, show_message)
        if show_image:
            self.extracted_message_edit.clear()

    def _log(self, message: str) -> None:
        self.log_output.append(message)

    def apply_action_keys(self, decrypt_private_key_path: str, encrypt_receiver_public_key_path: str) -> None:
        self.decrypt_private_edit.setText(decrypt_private_key_path)
        self.encrypt_receiver_public_edit.setText(encrypt_receiver_public_key_path)
