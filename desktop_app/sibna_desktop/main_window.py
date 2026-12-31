"""Main window for the Sibna desktop app (PySide6, Material 3 dark).

Professional desktop client for the Sibna Protocol v3.0.2:
- Two participants (Alice / Bob) driven by the real Python SDK.
- Identity creation, signed-prekey-bundle exchange, pinned X3DH session,
  Double-Ratchet end-to-end encrypted messaging.
- Material 3 dark theme, professional SVG icons (no emoji anywhere),
  status chips, message bubbles, and per-peer state.
"""
from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import theme
from .protocol_adapter import Participant

ASSET_DIR = Path(__file__).resolve().parent.parent / "assets"


def load_icon(name: str, size: int = 20) -> QIcon:
    """Load a professional SVG icon from assets/ (no emoji anywhere)."""
    path = ASSET_DIR / name
    if not path.exists():
        return QIcon()
    pm = QPixmap(str(path)).scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    return QIcon(pm)


# ── Peer card (sidebar) ──────────────────────────────────────────────

class PeerCard(QFrame):
    """Sidebar card representing one protocol participant."""

    def __init__(self, name: str, on_select, on_identity, on_bundle, on_session):
        super().__init__()
        self.name = name
        self.on_select = on_select
        self.setObjectName("PeerCard")
        self.setCursor(Qt.PointingHandCursor)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(4)

        name_lay = QHBoxLayout()
        self.name_lbl = QLabel(name)
        self.name_lbl.setObjectName("PeerName")
        status_dot = QLabel("●")
        status_dot.setObjectName("StatusDot")
        status_dot.setStyleSheet("color: #64748B;")
        name_lay.addWidget(self.name_lbl)
        name_lay.addStretch()
        name_lay.addWidget(status_dot)
        lay.addLayout(name_lay)

        self.status_lbl = QLabel("No identity")
        self.status_lbl.setObjectName("PeerStatus")
        status_row = QHBoxLayout()
        status_row.addWidget(self.status_lbl)
        status_row.addStretch(1)
        lay.addLayout(status_row)

        # Per-peer protocol actions (the real workflow entry points),
        # stacked full-width so labels are never truncated.
        id_btn = QPushButton("Create Identity Keys")
        id_btn.setObjectName("Primary")
        id_btn.setIcon(load_icon("key.svg", 16))
        id_btn.setFixedHeight(34)
        id_btn.clicked.connect(lambda: on_identity(name))
        lay.addWidget(id_btn)
        bundle_btn = QPushButton("Exchange PreKey Bundle")
        bundle_btn.setIcon(load_icon("group.svg", 16))
        bundle_btn.setFixedHeight(34)
        bundle_btn.clicked.connect(lambda: on_bundle(name))
        lay.addWidget(bundle_btn)
        sess_btn = QPushButton("Establish Session")
        sess_btn.setIcon(load_icon("login.svg", 16))
        sess_btn.setFixedHeight(34)
        sess_btn.clicked.connect(lambda: on_session(name))
        lay.addWidget(sess_btn)

        self.set_status("idle")

    def set_status(self, kind: str, text: str | None = None):
        chips = {
            "idle": ("#334155", "#94A3B8", text or "No identity"),
            "ready": ("#10B981", "#FFFFFF", text or "Identity ready"),
            "secure": ("#3B82F6", "#FFFFFF", text or "Session secure"),
        }
        bg, fg, label = chips[kind]
        self.status_lbl.setText(label)
        self.status_lbl.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border-radius: 10px; "
            f"padding: 2px 8px; font-size: 7.5pt; font-weight: 600;"
        )

    def mousePressEvent(self, event):  # noqa: N802
        self.on_select(self.name)


# ── Main window ──────────────────────────────────────────────────────

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Sibna Protocol v3.0.2 — Secure Desktop Client")
        self.setWindowIcon(load_icon("app.svg", 24))
        self.resize(1100, 700)
        self.setMinimumSize(800, 500)

        # Protocol participants (backed by the real Python SDK).
        self.alice = Participant("Alice")
        self.bob = Participant("Bob")
        self.alice.link(self.bob)
        self.bob.link(self.alice)
        self.participants: dict[str, Participant] = {
            "Alice": self.alice,
            "Bob": self.bob,
        }
        self.current_peer: str | None = "Alice"

        self._setup_ui()
        self._apply_status()

    # ── UI construction ────────────────────────────────────────────

    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Top bar
        top = QFrame()
        top.setObjectName("TopBar")
        top_lay = QHBoxLayout(top)
        top_lay.setContentsMargins(16, 8, 16, 8)
        icon_lbl = QLabel()
        icon_lbl.setPixmap(load_icon("app.svg", 24).pixmap(24, 24))
        top_lay.addWidget(icon_lbl)
        top_lay.addSpacing(8)
        title = QLabel("Sibna Protocol")
        title.setObjectName("AppTitle")
        sub = QLabel("v3.0.2 · End-to-End Encrypted Desktop Client")
        sub.setObjectName("AppSubtitle")
        col = QVBoxLayout()
        col.setSpacing(0)
        col.addWidget(title)
        col.addWidget(sub)
        top_lay.addLayout(col)
        top_lay.addStretch()
        root.addWidget(top)

        # Splitter: sidebar | chat
        splitter = QSplitter(Qt.Horizontal)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(300)
        sidebar.setMinimumWidth(300)
        sidebar.setMaximumWidth(300)
        s_lay = QVBoxLayout(sidebar)
        s_lay.setContentsMargins(16, 16, 16, 16)
        s_lay.setSpacing(8)

        s_title = QLabel("Participants")
        s_title.setObjectName("SidebarTitle")
        s_lay.addWidget(s_title)

        self.alice_card = PeerCard(
            "Alice", self._select_peer, self._create_identity, self._exchange_bundle, self._establish_session
        )
        self.bob_card = PeerCard(
            "Bob", self._select_peer, self._create_identity, self._exchange_bundle, self._establish_session
        )
        s_lay.addWidget(self.alice_card)
        s_lay.addWidget(self.bob_card)
        s_lay.addStretch()
        splitter.addWidget(sidebar)

        # Chat area
        chat = QFrame()
        chat.setObjectName("ChatArea")
        c_lay = QVBoxLayout(chat)
        c_lay.setContentsMargins(0, 0, 0, 0)
        c_lay.setSpacing(0)

        # Empty state
        self.empty_state = QFrame()
        e_lay = QVBoxLayout(self.empty_state)
        e_lay.setAlignment(Qt.AlignCenter)
        e_lay.setSpacing(12)
        empty_icon = QLabel()
        empty_icon.setPixmap(load_icon("key.svg", 48).pixmap(48, 48))
        empty_icon.setAlignment(Qt.AlignCenter)
        e_lay.addWidget(empty_icon)
        e_empty = QLabel("Start a secure conversation")
        e_empty.setStyleSheet("font-size: 12pt; font-weight: 600; color: #F8FAFC;")
        e_lay.addWidget(e_empty)
        e_sub = QLabel(
            "Create identities → exchange bundles → establish session → send"
        )
        e_sub.setStyleSheet("font-size: 8.5pt; color: #94A3B8;")
        e_lay.addWidget(e_sub)
        c_lay.addWidget(self.empty_state)

        # Messages area: widget bubbles sized to their content.
        self.msg_list = QListWidget()
        self.msg_list.setObjectName("ChatScrollArea")
        self.msg_list.setFrameShape(QFrame.NoFrame)
        self.msg_list.setStyleSheet("background-color: #0F172A;")
        self.msg_list.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        c_lay.addWidget(self.msg_list, 1)

        # Input bar (single-line, fixed comfortable height)
        input_bar = QFrame()
        input_bar.setObjectName("InputBar")
        i_lay = QHBoxLayout(input_bar)
        i_lay.setContentsMargins(16, 10, 16, 10)
        i_lay.setSpacing(10)
        self.msg_input = QLineEdit()
        self.msg_input.setPlaceholderText("Type a message…")
        self.msg_input.setFixedHeight(44)
        self.msg_input.returnPressed.connect(self._send_message)
        i_lay.addWidget(self.msg_input, 1)
        self.send_btn = QPushButton("Send")
        self.send_btn.setObjectName("SendButton")
        self.send_btn.setIcon(load_icon("send.svg", 18))
        self.send_btn.setFixedHeight(44)
        self.send_btn.clicked.connect(self._send_message)
        i_lay.addWidget(self.send_btn)
        c_lay.addWidget(input_bar)

        splitter.addWidget(chat)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([300, 800])
        root.addWidget(splitter, 1)

    def eventFilter(self, obj, event):  # noqa: N802
        from PySide6.QtCore import QEvent

        if obj is self.msg_input and event.type() == QEvent.KeyPress:
            if event.key() in (Qt.Key_Return, Qt.Key_Enter) and not (
                event.modifiers() & Qt.ShiftModifier
            ):
                self._send_message()
                return True
        return super().eventFilter(obj, event)

    # ── Logic ──────────────────────────────────────────────────────

    def _apply_status(self):
        for name, card in (("Alice", self.alice_card), ("Bob", self.bob_card)):
            p = self.participants[name]
            if p.data is None:
                card.set_status("idle", "No identity")
            elif p.session is None:
                card.set_status("ready", "Identity ready")
            else:
                card.set_status("secure", "Session secure")

    def _select_peer(self, name: str):
        self.current_peer = name
        self.empty_state.hide()
        self.msg_list.show()
        self.alice_card.setProperty("selected", name == "Alice")
        self.bob_card.setProperty("selected", name == "Bob")
        self.alice_card.style().unpolish(self.alice_card)
        self.alice_card.style().polish(self.alice_card)
        self.bob_card.style().unpolish(self.bob_card)
        self.bob_card.style().polish(self.bob_card)
        self.msg_input.setFocus()

    def _append_message(self, sender: str, text: str, is_me: bool):
        from datetime import datetime

        time_str = datetime.now().strftime("%H:%M")
        who = "You" if is_me else sender

        bubble = QFrame()
        bubble.setStyleSheet(
            "background-color: #1E3A8A; border-radius: 12px;"
            if is_me
            else "background-color: #1E293B; border-radius: 12px;"
        )
        bl = QVBoxLayout(bubble)
        bl.setContentsMargins(12, 8, 12, 8)
        bl.setSpacing(3)
        head = QHBoxLayout()
        name_lbl = QLabel(who)
        name_lbl.setStyleSheet("font-size: 8pt; font-weight: 700; color: #93C5FD;")
        time_lbl = QLabel(time_str)
        time_lbl.setStyleSheet("font-size: 7.5pt; color: #94A3B8;")
        head.addWidget(name_lbl)
        head.addStretch(1)
        head.addWidget(time_lbl)
        bl.addLayout(head)
        txt = QLabel(text)
        txt.setWordWrap(True)
        txt.setMaximumWidth(520)
        txt.setStyleSheet("font-size: 10pt; color: #F8FAFC;")
        bl.addWidget(txt)

        container = QWidget()
        container.setStyleSheet("background-color: transparent;")
        row = QHBoxLayout(container)
        row.setContentsMargins(8, 4, 8, 4)
        if is_me:
            row.addStretch(1)
        row.addWidget(bubble)
        if not is_me:
            row.addStretch(1)

        item = QListWidgetItem(self.msg_list)
        self.msg_list.addItem(item)
        self.msg_list.setItemWidget(item, container)
        container.adjustSize()
        item.setSizeHint(container.sizeHint())
        self.msg_list.scrollToBottom()

    def _create_identity(self, name: str):
        try:
            self.participants[name].create_identity()
            self._apply_status()
            self._refresh_status()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Identity", str(exc))

    def _exchange_bundle(self, name: str):
        try:
            p = self.participants[name]
            other = self.participants["Bob" if name == "Alice" else "Alice"]
            p.exchange_bundle(other)
            self._apply_status()
            self._refresh_status()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Bundle", str(exc))

    def _establish_session(self, name: str):
        try:
            self._ensure_session(name)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Session", str(exc))

    def _ensure_session(self, sender_name: str) -> None:
        """Idempotently run the full protocol flow in the SDK:
        identities (if missing) → bundle exchange both ways → pinned
        X3DH session. The UI stays thin; all cryptography lives in
        `sibna` (protocol_adapter). Safe to call repeatedly.
        """
        alice = self.participants["Alice"]
        bob = self.participants["Bob"]
        if alice.data is None:
            alice.create_identity()
        if bob.data is None:
            bob.create_identity()
        if alice.bundle_received is None:
            bob.exchange_bundle(alice)
        if bob.bundle_received is None:
            alice.exchange_bundle(bob)
        if alice.session is None or bob.session is None:
            alice.establish_session(bob)
        self._apply_status()
        self._refresh_status()

    def _send_message(self):
        # Default sender is Alice when no card was clicked — sending must
        # never silently do nothing.
        sender_name = self.current_peer or "Alice"
        text = self.msg_input.text().strip()
        if not text:
            return
        try:
            self._ensure_session(sender_name)
            p = self.participants[sender_name]
            other = self.participants["Bob" if sender_name == "Alice" else "Alice"]
            ct = p.send_message(text)
            received = other.decrypt_message(ct)
            if received != text:
                raise RuntimeError("Decrypted text mismatch")
            self.empty_state.hide()
            self.msg_list.show()
            self._append_message("You", text, True)
            self._append_message(other.name, received, False)
            self.msg_input.clear()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Send", str(exc))

    def _refresh_status(self):
        self._apply_status()

    # Expose per-peer action buttons for the sidebar via small helper:
    def _action_buttons(self, name: str) -> QHBoxLayout:
        lay = QHBoxLayout()
        lay.setSpacing(6)
        id_btn = QPushButton("Identity")
        id_btn.setObjectName("Primary")
        id_btn.setIcon(load_icon("key.svg", 16))
        id_btn.clicked.connect(lambda: self._create_identity(name))
        lay.addWidget(id_btn)
        bundle_btn = QPushButton("Bundle")
        bundle_btn.setIcon(load_icon("group.svg", 16))
        bundle_btn.clicked.connect(lambda: self._exchange_bundle(name))
        lay.addWidget(bundle_btn)
        sess_btn = QPushButton("Session")
        sess_btn.setIcon(load_icon("login.svg", 16))
        sess_btn.clicked.connect(lambda: self._establish_session(name))
        lay.addWidget(sess_btn)
        return lay


def main():
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(theme.QSS)
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    main()
