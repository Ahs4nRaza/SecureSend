from PySide6.QtWidgets import QMainWindow, QTabWidget

from models.trusted_keys import TrustedKeysStore
from ui.key_manager_dialog import KeyManagerDialog
from utils.app_paths import get_trusted_keys_path

from ui.covert_tab import CovertTab
from ui.standard_tab import StandardTab


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SecureSend")
        self.resize(920, 700)

        self.decrypt_private_key_path = ""
        self.encrypt_receiver_public_key_path = ""
        self.trusted_keys_store = TrustedKeysStore(get_trusted_keys_path())

        tabs = QTabWidget()
        self.standard_tab = StandardTab(self)
        self.covert_tab = CovertTab(self)
        tabs.addTab(self.standard_tab, "Standard Transfer")
        tabs.addTab(self.covert_tab, "Covert Mode")
        self.setCentralWidget(tabs)
        self._apply_action_keys()

    def open_private_key_manager(self) -> None:
        dialog = KeyManagerDialog(
            trusted_keys_store=self.trusted_keys_store,
            local_private_key_path=self.decrypt_private_key_path,
            mode="private_only",
            window_title="Select Private Key For Decryption",
            accept_button_text="Use Private Key",
            parent=self,
        )
        if dialog.exec():
            self.decrypt_private_key_path = dialog.local_private_key_path
            self._apply_action_keys()

    def open_public_key_manager(self) -> None:
        dialog = KeyManagerDialog(
            trusted_keys_store=self.trusted_keys_store,
            receiver_public_key_path=self.encrypt_receiver_public_key_path,
            mode="public_only",
            window_title="Select Recipient Public Key For Encryption",
            accept_button_text="Use Public Key",
            parent=self,
        )
        if dialog.exec():
            self.encrypt_receiver_public_key_path = dialog.receiver_public_key_path
            self._apply_action_keys()

    def _apply_action_keys(self) -> None:
        self.standard_tab.apply_action_keys(
            decrypt_private_key_path=self.decrypt_private_key_path,
            encrypt_receiver_public_key_path=self.encrypt_receiver_public_key_path,
        )
        self.covert_tab.apply_action_keys(
            decrypt_private_key_path=self.decrypt_private_key_path,
            encrypt_receiver_public_key_path=self.encrypt_receiver_public_key_path,
        )
