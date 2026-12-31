import os

BASE = os.path.join(os.path.dirname(__file__), "..", "desktop_app", "assets")
os.makedirs(BASE, exist_ok=True)

ICONS = {
    "app.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#1E3A8A"/><g fill="none" stroke="#93C5FD" stroke-width="3" stroke-linecap="round"><path d="M20 28h24M20 40h24"/><circle cx="32" cy="18" r="4" fill="#60A5FA"/><path d="M26 26l-6-6 6-6M38 26l6-6-6-6"/></g></svg>""",
    "send.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M2 21l21-9L2 3v7l15 2-15 2z" fill="#3B82F6"/><path d="M2 21h19" fill="#1E3A8A"/></svg>""",
    "receive.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M22 3L2 12l10 9 1-1 10-9-20-9z" fill="#3B82F6"/><path d="M2 3h19" fill="#1E3A8A"/></svg>""",
    "key.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect x="5" y="5" width="14" height="14" rx="2" fill="none" stroke="#1E3A8A" stroke-width="2"/><path d="M8 12h8M12 8v8" stroke="#3B82F6" stroke-width="2"/></svg>""",
    "group.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="9" cy="8" r="3" fill="#3B82F6"/><circle cx="15" cy="8" r="3" fill="#60A5FA"/><circle cx="12" cy="15" r="3" fill="#93C5FD"/></svg>""",
    "login.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10 10-4.5 10-10S17.5 2 12 2z" fill="#1E3A8A"/><path d="M15 8l-4 4 4 4" stroke="#93C5FD" stroke-width="2" fill="none"/><path d="M9 12h6" stroke="#93C5FD" stroke-width="2"/></svg>""",
    "logout.svg": """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" stroke="#93C5FD" stroke-width="2" fill="none"/><path d="M16 17l4-4-4-4" stroke="#93C5FD" stroke-width="2" fill="none"/><path d="M20 12H4" stroke="#93C5FD" stroke-width="2"/></svg>""",
}

for name, content in ICONS.items():
    with open(os.path.join(BASE, name), "w") as f:
        f.write(content)
print(sorted(os.listdir(BASE)))
