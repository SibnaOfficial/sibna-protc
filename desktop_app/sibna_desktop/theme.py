"""Material 3 dark theme for the Sibna desktop app.

Design tokens follow the Material 3 "dark" color scheme with a blue
primary (Sibna identity), and professional flat icons from
`assets/*.svg` (never emoji).
"""

QSS = """
/* ── Window & base ────────────────────────────────────────────────── */
QMainWindow {
    background-color: #0F172A;
    color: #F8FAFC;
    font: 10pt "Segoe UI", "Noto Sans", "Liberation Sans", sans-serif;
}

QWidget {
    background-color: transparent;
    color: #F8FAFC;
}

/* ── Top bar ──────────────────────────────────────────────────────── */
#TopBar {
    background-color: #0F172A;
    border-bottom: 1px solid #334155;
    padding: 8px 16px;
}

#AppTitle {
    font-size: 13pt;
    font-weight: 700;
    color: #60A5FA;
}

#AppSubtitle {
    font-size: 8.5pt;
    color: #94A3B8;
}

/* ── Sidebar ──────────────────────────────────────────────────────── */
#Sidebar {
    background-color: #1E293B;
    border-right: 1px solid #334155;
    padding: 16px;
}

#SidebarTitle {
    font-size: 11pt;
    font-weight: 700;
    color: #F8FAFC;
    padding-bottom: 12px;
}

#PeerCard {
    background-color: #0F172A;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 10px;
    margin-bottom: 8px;
}

#PeerCard:selected {
    border-color: #60A5FA;
    background-color: #1E293B;
}

#PeerName {
    font-size: 10pt;
    font-weight: 600;
    color: #F8FAFC;
}

#PeerStatus {
    font-size: 8pt;
    color: #94A3B8;
}

/* ── Chat area ────────────────────────────────────────────────────── */
#ChatArea {
    background-color: #0F172A;
}

#ChatScrollArea {
    background-color: #0F172A;
    border: none;
}

#MessageBubble {
    border-radius: 12px;
    padding: 8px 12px;
    margin: 4px 8px;
    font-size: 9.5pt;
}

#MessageBubble:me {
    background-color: #1E3A8A;
    color: #FFFFFF;
    margin-left: 60px;
}

#MessageBubble:them {
    background-color: #1E293B;
    color: #E2E8F0;
    margin-right: 60px;
}

#MessageTime {
    font-size: 7.5pt;
    color: #64748B;
    margin-top: 2px;
}

/* ── Input bar ────────────────────────────────────────────────────── */
#InputBar {
    background-color: #0F172A;
    border-top: 1px solid #334155;
    padding: 10px 16px;
}

QLineEdit {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 22px;
    color: #F8FAFC;
    padding: 6px 16px;
    font-size: 9.5pt;
}
QLineEdit:focus {
    border-color: #60A5FA;
}

QPushButton#SendButton {
    background-color: #60A5FA;
    color: #FFFFFF;
    border: none;
    border-radius: 22px;
    padding: 6px 16px;
    font-weight: 600;
    min-width: 70px;
}
QPushButton#SendButton:hover { background-color: #3B82F6; }
QPushButton#SendButton:pressed { background-color: #2563EB; }
QPushButton#SendButton:disabled { background-color: #334155; color: #94A3B8; }

/* ── Generic buttons ──────────────────────────────────────────────── */
QPushButton {
    background-color: #1E293B;
    color: #F8FAFC;
    border: 1px solid #334155;
    border-radius: 8px;
    padding: 6px 14px;
    font-weight: 600;
    font-size: 8.5pt;
}
QPushButton:hover { background-color: #334155; border-color: #60A5FA; }
QPushButton:pressed { background-color: #0F172A; }
QPushButton:disabled { background-color: #0F172A; color: #64748B; border-color: #334155; }

QPushButton#Primary {
    background-color: #60A5FA;
    border: none;
    color: #FFFFFF;
}
QPushButton#Primary:hover { background-color: #3B82F6; }
QPushButton#Primary:pressed { background-color: #2563EB; }

QPushButton#Success {
    background-color: #10B981;
    border: none;
    color: #FFFFFF;
}
QPushButton#Success:hover { background-color: #059669; }

QPushButton#Warning {
    background-color: #F59E0B;
    border: none;
    color: #FFFFFF;
}
QPushButton#Warning:hover { background-color: #D97706; }

/* ── Status chips ─────────────────────────────────────────────────── */
#StatusChip {
    border-radius: 10px;
    padding: 2px 8px;
    font-size: 7.5pt;
    font-weight: 600;
}
#StatusChip#Idle { background-color: #334155; color: #94A3B8; }
#StatusChip#Ready { background-color: #10B981; color: #FFFFFF; }
#StatusChip#Secure { background-color: #3B82F6; color: #FFFFFF; }

/* ── Misc ─────────────────────────────────────────────────────────── */
QSplitter::handle { background-color: #1E293B; width: 2px; }
QScrollBar:vertical {
    background-color: #0F172A;
    width: 10px;
    border: none;
    margin: 0;
}
QScrollBar::handle:vertical {
    background-color: #334155;
    min-height: 20px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover { background-color: #475569; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { height: 0; }

QLabel {
    color: #CBD5E1;
}

QTextBrowser, QTextEdit {
    background-color: #0F172A;
    color: #F8FAFC;
    border: none;
    selection-background-color: #1E3A8A;
}

QTextBrowser QAbstractScrollArea, QTextEdit QAbstractScrollArea {
    background-color: #0F172A;
}
"""

# Material 3 dark palette tokens
COLORS = {
    "bg": "#0F172A",
    "surface": "#1E293B",
    "primary": "#60A5FA",
    "on_primary": "#FFFFFF",
    "on_surface": "#F8FAFC",
    "on_surface_variant": "#94A3B8",
    "outline": "#334155",
    "success": "#10B981",
    "warning": "#F59E0B",
    "error": "#EF4444",
    "surface_variant": "#1E293B",
}
