#!/usr/bin/env python3
"""AskFirstBot — Discord slash command /cek via Interactions Endpoint URL.

Bukan bot gateway: Discord mengirim HTTP POST ke endpoint ini setiap
user menjalankan /cek. Alurnya:

1. Verifikasi signature Ed25519 (header X-Signature-Ed25519 +
   X-Signature-Timestamp) terhadap DISCORD_PUBLIC_KEY. Gagal = 401.
2. PING (type 1) dijawab PONG ({"type": 1}).
3. Slash command /cek (type 2) langsung dibalas type 4 berisi
   "Lagi dicek..." + hasil cepat aturan dasar (tanpa jaringan, jadi
   di bawah 1 detik; tidak pernah bilang aman di tahap ini).
   Pemeriksaan penuh (OpenRouter/Groq + Tavily paralel, batas total
   10 detik) jalan di thread, lalu balasan itu diedit jadi hasil
   akhir lewat PATCH /webhooks/{application_id}/{interaction_token}
   /messages/@original. Hasil akhir melampirkan meme satpam sesuai
   vonis sebagai embed gambar DI BAWAH teks skor (content tetap
   pertama, embed hanya gambar tanpa judul/deskripsi, jadi skor dan
   tanda bahaya terbaca dulu). File meme hilang/gagal kirim =
   fallback teks saja, vonis tidak pernah ikut gagal.

Kunci hanya dari env/konektor Sprites:
- DISCORD_PUBLIC_KEY      (wajib; dari Discord Developer Portal)
- DISCORD_APPLICATION_ID  (opsional; default dari payload interaksi)
- OPENROUTER_API_KEY / GROQ_API_KEY / TAVILY_API_KEY (opsional; QC lapis 2-3)
- PORT                    (opsional; default 8080)

Token interaksi dan kunci API tidak pernah ditulis ke log; isi pesan
user juga tidak dilog (yang dilog hanya status, tersamar).
Hanya pustaka standar Python.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cek_dulu import (check_message, normalize_lang, quick_check,
                      redact_pii, render_quick, resolve_lang, safe_log)

logger = logging.getLogger("askfirstbot")

MAX_LEN = 1900  # batas pesan Discord 2000 karakter
DISCORD_API = "https://discord.com/api/v10"

# ------------------------------------------------------------- Ed25519 verify
# Verifikasi murni Python (RFC 8032) supaya tidak perlu dependensi.
# Hanya verify, tidak ada signing/private key di kode produksi.

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)


def _edwards(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom2 = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _Q
    return x3, y3


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    """Perkalian skalar koordinat extended (cepat, tanpa inversi per bit).

    Versi afin rekursif ~0,4 dtk di mesin ini; di Sprite bisa mendekati
    batas 3 detik Discord. Extended: satu inversi saja di akhir.
    """
    if e == 0:
        return 0, 1
    # Titik extended (X, Y, Z, T) dengan x=X/Z, y=Y/Z, T=XY/Z.
    def add(p1, p2):
        x1, y1, z1, t1 = p1
        x2, y2, z2, t2 = p2
        a = (y1 - x1) * (y2 - x2) % _Q
        b = (y1 + x1) * (y2 + x2) % _Q
        c = 2 * _D * t1 * t2 % _Q
        d = 2 * z1 * z2 % _Q
        e_ = (b - a) % _Q
        f = (d - c) % _Q
        g = (d + c) % _Q
        h = (b + a) % _Q
        return e_ * f % _Q, g * h % _Q, f * g % _Q, e_ * h % _Q

    result = (0, 1, 1, 0)  # identitas
    addend = (p[0], p[1], 1, p[0] * p[1] % _Q)
    while e:
        if e & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        e >>= 1
    x, y, z, _t = result
    z_inv = pow(z, _Q - 2, _Q)
    return x * z_inv % _Q, y * z_inv % _Q


def _decode_int(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _decode_point(data: bytes) -> tuple[int, int] | None:
    if len(data) != 32:
        return None
    y = _decode_int(data) & ((1 << 255) - 1)
    sign = (data[31] >> 7) & 1
    if y >= _Q:
        return None
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    # Pastikan titik benar-benar di kurva: -x^2 + y^2 = 1 + d x^2 y^2
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        return None
    return x, y


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True bila signature Ed25519 valid untuk message (RFC 8032)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_point = _decode_point(signature[:32])
    a_point = _decode_point(public_key)
    s_value = _decode_int(signature[32:])
    if r_point is None or a_point is None or s_value >= _L:
        return False
    h = _decode_int(hashlib.sha512(
        signature[:32] + public_key + message).digest()) % _L
    # Persamaan verifikasi: [S]B == R + [H(R,A,M)]A
    left = _scalarmult(_B, s_value)
    right = _edwards(r_point, _scalarmult(a_point, h))
    return left == right


def verify_discord_signature(public_key_hex: str, signature_hex: str,
                             timestamp: str, body: bytes) -> bool:
    """Verifikasi header signature Discord atas timestamp + body mentah."""
    try:
        public_key = bytes.fromhex(public_key_hex)
        signature = bytes.fromhex(signature_hex)
    except (ValueError, TypeError):
        return False
    if not timestamp:
        return False
    return ed25519_verify(public_key, timestamp.encode() + body, signature)


# ------------------------------------------------------------- follow-up

# Meme satpam per vonis, file .webp di folder yang sama dengan
# interactions.py (di Sprite: app/). Di-deploy bareng kode; kalau
# file-nya tidak ada, balasan tetap terkirim sebagai teks saja.
MEME_DIR = Path(__file__).resolve().parent
MEME_BAHAYA = "meme-bahaya.webp"
MEME_HATI_HATI = "meme-hati-hati.webp"
MEME_BELUM_ADA_TANDA_BAHAYA = "meme-belum-ada-tanda-bahaya.webp"
MEME_TIDAK_LENGKAP = "meme-tidak-lengkap.webp"
MEME_FILES = {MEME_BAHAYA, MEME_HATI_HATI,
              MEME_BELUM_ADA_TANDA_BAHAYA, MEME_TIDAK_LENGKAP}
MAX_MEME_BYTES = 8 * 1024 * 1024


def meme_filename_for_verdict(verdict) -> str:
    """Pilih meme dari label/skor/incomplete vonis akhir.

    Keputusan urutan: BAHAYA selalu menang atas incomplete — pesan
    "jangan klik" tidak boleh dilembutkan meme bingung, dan peringatan
    pengecekan tidak lengkap sudah tertulis di teks vonisnya. Di luar
    BAHAYA, incomplete menang atas HATI-HATI/BELUM ADA TANDA BAHAYA:
    hasil yang belum tuntas tidak boleh ditempeli meme hijau yang
    terkesan menenangkan.
    """
    label = getattr(verdict, "label", "")
    score = getattr(verdict, "score", 0) or 0
    if label == "BAHAYA" or score >= 60:
        return MEME_BAHAYA
    if getattr(verdict, "incomplete", False):
        return MEME_TIDAK_LENGKAP
    if label == "HATI-HATI" or score >= 25:
        return MEME_HATI_HATI
    return MEME_BELUM_ADA_TANDA_BAHAYA


def _load_meme(filename: str | None, meme_dir=None) -> bytes | None:
    """Baca file meme; None bila tidak dikenal/hilang/rusak/kegedean."""
    if filename not in MEME_FILES:
        return None
    path = (Path(meme_dir) if meme_dir is not None else MEME_DIR) / filename
    try:
        data = path.read_bytes()
    except OSError:
        safe_log(logger, "meme %s tidak terbaca, fallback teks", filename)
        return None
    if not data or len(data) > MAX_MEME_BYTES \
            or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        safe_log(logger, "meme %s tidak valid, fallback teks", filename)
        return None
    return data


def _multipart_body(payload: dict, filename: str,
                    data: bytes) -> tuple[bytes, str]:
    """Body multipart/form-data Discord: payload_json + files[0]."""
    boundary = "askfirstbot-" + secrets.token_hex(16)
    head = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="payload_json"\r\n'
        "Content-Type: application/json\r\n\r\n"
        f"{json.dumps(payload)}\r\n"
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="files[0]"; '
        f'filename="{filename}"\r\n'
        "Content-Type: image/webp\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return head + data + tail, f"multipart/form-data; boundary={boundary}"


def send_followup(application_id: str, interaction_token: str,
                  content: str, opener=None,
                  meme_filename: str | None = None,
                  meme_dir=None) -> bool:
    """PATCH balasan pertama (@original) jadi hasil akhir. Token tidak dilog.

    Bila meme_filename diberikan dan file-nya terbaca, PATCH dikirim
    multipart: content teks skor tetap di atas, meme jadi embed gambar
    (attachment://) di bawahnya. File hilang atau PATCH multipart
    gagal = ulangi sekali sebagai teks saja, supaya vonis tetap sampai.
    """
    url = (f"{DISCORD_API}/webhooks/{application_id}/"
           f"{interaction_token}/messages/@original")
    base_payload = {
        "content": content[:MAX_LEN],
        "allowed_mentions": {"parse": []},  # teks user tidak bisa mention
    }
    open_fn = opener or urllib.request.urlopen

    def attempt(data: bytes, content_type: str) -> bool:
        req = urllib.request.Request(
            url, data=data, method="PATCH",
            headers={"Content-Type": content_type,
                     "User-Agent": "AskFirstBot/1.0"})
        try:
            with open_fn(req, timeout=20) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            safe_log(logger, "follow-up gagal: %s", type(exc).__name__)
            return False

    meme_data = _load_meme(meme_filename, meme_dir=meme_dir)
    if meme_data is not None:
        payload = dict(base_payload)
        # Embed hanya gambar, tanpa judul/deskripsi: Discord menaruh
        # embed di bawah content, jadi skor terbaca dulu, meme menyusul.
        payload["embeds"] = [{
            "image": {"url": f"attachment://{meme_filename}"},
        }]
        payload["attachments"] = [{"id": 0, "filename": meme_filename}]
        body, content_type = _multipart_body(
            payload, meme_filename, meme_data)
        if attempt(body, content_type):
            return True
        safe_log(logger, "follow-up meme gagal, ulangi teks saja")
    return attempt(json.dumps(base_payload).encode(), "application/json")


def process_and_followup(application_id: str, interaction_token: str,
                         text: str, checker=None, opener=None,
                         lang: str | None = None, meme_dir=None) -> bool:
    """Jalankan pemeriksaan lalu kirim hasilnya sebagai follow-up.

    Bahasa balasan mengikuti pesan, atau pilihan user lewat /cek lang.
    Meme satpam dipilih dari vonis akhir (error internal = meme
    pengecekan tidak lengkap) dan ditempel di bawah teks skor.
    """
    resolved = resolve_lang(text, lang)
    meme_filename = MEME_TIDAK_LENGKAP
    try:
        if checker is not None:
            try:
                verdict = checker(text, lang=lang)
            except TypeError:
                verdict = checker(text)
        else:
            verdict = check_message(text, lang=lang)
        verdict.lang = resolved
        content = verdict.render()
        meme_filename = meme_filename_for_verdict(verdict)
    except Exception as exc:  # jangan sampai user menunggu selamanya
        safe_log(logger, "pemeriksaan error: %s", type(exc).__name__)
        content = ("⚠️ Pengecekan tidak lengkap (error internal). "
                   "Kalau ragu, jangan klik linknya."
                   if resolved == "id" else
                   "⚠️ Incomplete check (internal error). "
                   "If in doubt, do not click the link.")
    return send_followup(application_id, interaction_token, content,
                         opener=opener, meme_filename=meme_filename,
                         meme_dir=meme_dir)


# ------------------------------------------------------------- HTTP handler

def handle_interaction(payload: dict, public_key_hex: str,
                       signature_hex: str, timestamp: str,
                       body: bytes, *, spawn=None, checker=None,
                       opener=None, quick_checker=None) -> tuple[int, dict]:
    """Inti handler, terpisah dari HTTP supaya bisa dites langsung.

    Mengembalikan (status_http, body_json). Untuk /cek, balasan pertama
    type 4 ("Lagi dicek..." + aturan dasar tanpa jaringan) dikirim
    sinkron — terukur jauh di bawah 1 detik lokal, termasuk verifikasi
    signature. Pemeriksaan penuh jalan lewat spawn (default thread)
    dan mengedit balasan itu jadi hasil akhir.
    """
    if not verify_discord_signature(public_key_hex, signature_hex,
                                    timestamp, body):
        return 401, {"error": "invalid request signature"}
    itype = payload.get("type")
    if itype == 1:  # PING -> PONG
        return 200, {"type": 1}
    if itype != 2:
        return 400, {"error": "unsupported interaction type"}
    data = payload.get("data") or {}
    if data.get("name") != "cek":
        return 400, {"error": "unknown command"}
    text = ""
    lang = None
    for option in data.get("options") or []:
        if option.get("name") == "pesan":
            text = str(option.get("value") or "")
        elif option.get("name") == "lang":
            lang = normalize_lang(str(option.get("value") or ""))
    application_id = str(payload.get("application_id") or
                         os.environ.get("DISCORD_APPLICATION_ID", ""))
    token = str(payload.get("token") or "")

    if not text.strip():
        guidance = ("Kirim pesan mencurigakannya lewat "
                    "`/cek pesan:...`, nanti saya periksa link dan "
                    "kata-katanya."
                    if lang == "id" else
                    "Send the suspicious message with "
                    "`/cek pesan:...` and I will check its links and "
                    "wording.")
        return 200, {"type": 4, "data": {
            "content": guidance,
            "flags": 64,  # ephemeral: hanya user yang cek yang lihat
            "allowed_mentions": {"parse": []},
        }}

    # Balasan pertama sinkron: aturan dasar tanpa jaringan saja.
    # RDAP/redirect/OpenRouter-Groq/Tavily menyusul di thread latar.
    if quick_checker is not None:
        try:
            quick = quick_checker(text, lang=lang)
        except TypeError:
            quick = quick_checker(text)
    else:
        quick = quick_check(text, lang=lang)
    first_reply = render_quick(quick)[:MAX_LEN]

    def work() -> None:
        process_and_followup(application_id, token, text,
                             checker=checker, opener=opener, lang=lang)

    if spawn is not None:
        spawn(work)
    else:
        threading.Thread(target=work, daemon=True).start()
    return 200, {"type": 4, "data": {
        "content": first_reply,
        "flags": 64,  # ephemeral: hanya user yang cek yang lihat
        "allowed_mentions": {"parse": []},
    }}


class InteractionsHandler(BaseHTTPRequestHandler):
    public_key_hex = ""  # diisi dari env saat server dibuat

    def log_message(self, format: str, *args: object) -> None:
        # Log akses bawaan dimatikan: tidak ada isi pesan/token di log.
        pass

    def _send_json(self, status: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.rstrip("/") in {"", "/health"}:
            self._send_json(200, {"ok": True, "service": "AskFirstBot"})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path.rstrip("/") not in {"", "/interactions"}:
            self._send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        try:
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            payload = {}
        started = time.monotonic()
        status, obj = handle_interaction(
            payload, self.public_key_hex,
            self.headers.get("X-Signature-Ed25519", ""),
            self.headers.get("X-Signature-Timestamp", ""), body)
        safe_log(logger, "interaksi status=%s type=%s balas_pertama=%dms",
                 status, payload.get("type"),
                 round((time.monotonic() - started) * 1000))
        self._send_json(status, obj)


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="AskFirstBot interactions endpoint (slash /cek).")
    parser.add_argument("--port", type=int, default=None,
                        help="port HTTP; default dari env PORT, lalu 8080. "
                             "Di Sprite samakan dengan --http-port service.")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    public_key = os.environ.get("DISCORD_PUBLIC_KEY", "")
    if not public_key:
        logger.error("DISCORD_PUBLIC_KEY belum dipasang di env/konektor.")
        return 1
    port = args.port or int(os.environ.get("PORT", "8080"))
    handler = type("BoundHandler", (InteractionsHandler,),
                   {"public_key_hex": public_key})
    server = ThreadingHTTPServer(("0.0.0.0", port), handler)
    safe_log(logger, "AskFirstBot interactions endpoint di port %s "
                     "(slash /cek, tanpa gateway, tanpa polling)", port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
