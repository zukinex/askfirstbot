#!/usr/bin/env python3
"""Daftarkan slash command /cek ke Discord (sekali jalan, manual).

Butuh env DISCORD_BOT_TOKEN dan DISCORD_APPLICATION_ID — dari
Developer Portal / konektor Sprites, jangan tulis di kode dan jangan
screenshot tokennya. Skrip ini tidak dijalankan otomatis.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

COMMAND = {
    "name": "cek",
    "description": "Cek pesan/link mencurigakan sebelum klik",
    "options": [{
        "name": "pesan",
        "description": "Tempel pesan atau link yang mencurigakan / "
                       "Paste the suspicious message or link",
        "type": 3,  # STRING
        "required": True,
    }, {
        "name": "lang",
        "description": "Bahasa balasan / Reply language "
                       "(default: ikut pesan / follows the message)",
        "type": 3,  # STRING
        "required": False,
        "choices": [
            {"name": "Auto (ikut pesan / follow message)", "value": "auto"},
            {"name": "Indonesia", "value": "id"},
            {"name": "English", "value": "en"},
        ],
    }],
}


def main() -> int:
    token = os.environ.get("DISCORD_BOT_TOKEN", "")
    app_id = os.environ.get("DISCORD_APPLICATION_ID", "")
    if not token or not app_id:
        print("Pasang DISCORD_BOT_TOKEN dan DISCORD_APPLICATION_ID di env.",
              file=sys.stderr)
        return 1
    req = urllib.request.Request(
        f"https://discord.com/api/v10/applications/{app_id}/commands",
        data=json.dumps([COMMAND]).encode(), method="PUT",
        headers={"Authorization": f"Bot {token}",
                 "Content-Type": "application/json",
                 "User-Agent": "AskFirstBot/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        print(f"Slash command /cek terdaftar (HTTP {resp.status}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
