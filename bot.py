#!/usr/bin/env python3
"""AskFirstBot — titik masuk.

Dulu bot gateway (discord.py, koneksi websocket terus-menerus).
Sekarang slash command /cek via Interactions Endpoint URL (HTTP):
server hanya bangun saat Discord mengirim interaksi, cocok untuk
Sprite yang harus tidur saat sepi. Implementasi di interactions.py.
"""

from interactions import main

if __name__ == "__main__":
    raise SystemExit(main())
