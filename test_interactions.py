#!/usr/bin/env python3
"""Tes Interactions Endpoint: signature Ed25519, PING/PONG, /cek balasan
pertama type 4 (<1 detik) lalu diedit jadi hasil akhir.
Signing hanya di tes (kunci contoh), produksi hanya verify.
Jalankan: python3 -m unittest -v
"""

import hashlib
import io
import json
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path

import cek_dulu as cd
import interactions as ix

# ---------------------------------------------------------- Ed25519 signing
# Hanya untuk tes: buat pasangan kunci contoh dan tanda tangani payload
# seperti Discord. Tidak ada private key asli di mana pun.

_Q, _L, _D = ix._Q, ix._L, ix._D


def _encode_point(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def make_keypair(seed: bytes = b"askfirstbot-test-seed-32-bytes!!"):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    public = _encode_point(ix._scalarmult(ix._B, a))
    return public, a, h[32:]


def sign(a: int, prefix: bytes, public: bytes, message: bytes) -> bytes:
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(),
                       "little") % _L
    r_point = _encode_point(ix._scalarmult(ix._B, r))
    k = int.from_bytes(hashlib.sha512(
        r_point + public + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


PUBLIC, _A, _PREFIX = make_keypair()


def signed(payload: dict, timestamp: str = "1766700000"):
    body = json.dumps(payload).encode()
    signature = sign(_A, _PREFIX, PUBLIC, timestamp.encode() + body)
    return body, signature.hex(), timestamp


def parse_followup(req):
    """Ambil payload JSON dari PATCH teks biasa maupun multipart meme."""
    content_type = req.get_header("Content-type") or ""
    if "multipart/form-data" not in content_type:
        return json.loads(req.data.decode())
    boundary = content_type.split("boundary=", 1)[1].encode()
    for part in req.data.split(b"--" + boundary):
        if b'name="payload_json"' in part:
            return json.loads(part.split(b"\r\n\r\n", 1)[1].strip())
    raise AssertionError("payload_json tidak ada di multipart")


class SignatureTest(unittest.TestCase):
    def test_valid_signature_passes(self):
        body, sig, ts = signed({"type": 1})
        self.assertTrue(ix.verify_discord_signature(
            PUBLIC.hex(), sig, ts, body))

    def test_invalid_signature_rejected(self):
        body, sig, ts = signed({"type": 1})
        bad = bytes([int(sig[:2], 16) ^ 1]).hex() + sig[2:]
        self.assertFalse(ix.verify_discord_signature(
            PUBLIC.hex(), bad, ts, body))

    def test_tampered_body_rejected(self):
        body, sig, ts = signed({"type": 1})
        self.assertFalse(ix.verify_discord_signature(
            PUBLIC.hex(), sig, ts, body + b" "))

    def test_rfc8032_vector(self):
        # Vektor resmi RFC 8032 (pesan kosong).
        public = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ix.ed25519_verify(public, b"", signature))
        self.assertFalse(ix.ed25519_verify(public, b"x", signature))


class InteractionFlowTest(unittest.TestCase):
    def test_ping_pong(self):
        payload = {"type": 1}
        body, sig, ts = signed(payload)
        status, obj = ix.handle_interaction(payload, PUBLIC.hex(), sig, ts, body)
        self.assertEqual((status, obj), (200, {"type": 1}))

    def test_bad_signature_401(self):
        payload = {"type": 1}
        body, sig, ts = signed(payload)
        status, _ = ix.handle_interaction(
            payload, PUBLIC.hex(), "00" * 64, ts, body)
        self.assertEqual(status, 401)

    def test_cek_immediate_reply_then_edit_final(self):
        payload = {
            "type": 2, "application_id": "1234567890", "token": "tok-test",
            "data": {"name": "cek", "options": [{
                "name": "pesan",
                "value": "Menang hadiah, klaim bri-hadiah.example, "
                         "masukkan OTP 123456"}]},
        }
        body, sig, ts = signed(payload)
        jobs, sent = [], []

        class FakeResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_opener(req, timeout=None):
            sent.append((req.full_url, req.get_method(),
                         parse_followup(req)))
            return FakeResp()

        def checker(text):
            return cd.check_message(text, use_rdap=False, use_ai=False,
                                    use_tavily=False,
                                    use_redirect_check=False)

        start = time.time()
        status, obj = ix.handle_interaction(
            payload, PUBLIC.hex(), sig, ts, body,
            spawn=jobs.append, checker=checker, opener=fake_opener)
        elapsed = time.time() - start
        # Balasan pertama langsung type 4, bukan deferred loading.
        self.assertEqual(status, 200)
        self.assertEqual(obj["type"], 4)
        self.assertLess(elapsed, 1.0)  # syarat: di bawah 1 detik
        first = obj["data"]["content"]
        self.assertIn("Lagi dicek", first)
        self.assertIn("BAHAYA", first)  # tanda awal aturan dasar
        self.assertNotIn("aman", first.lower().replace(
            "tanda bahaya", ""))
        self.assertEqual(obj["data"]["allowed_mentions"], {"parse": []})
        self.assertEqual(len(jobs), 1)
        jobs[0]()  # jalankan pekerjaan latar: follow-up PATCH
        self.assertEqual(len(sent), 1)
        url, method, data = sent[0]
        self.assertEqual(method, "PATCH")
        self.assertIn("/webhooks/1234567890/tok-test/messages/@original", url)
        self.assertIn("BAHAYA", data["content"])
        self.assertNotIn("123456", data["content"].split("Link")[0]
                         if "Link" in data["content"] else data["content"])
        self.assertEqual(data["allowed_mentions"], {"parse": []})

    def test_cek_benign_first_reply_never_says_safe(self):
        payload = {
            "type": 2, "application_id": "1234567890", "token": "tok-test",
            "data": {"name": "cek", "options": [{
                "name": "pesan",
                "value": "Detail resmi di https://www.bca.co.id/promo"}]},
        }
        body, sig, ts = signed(payload)
        jobs = []
        start = time.time()
        status, obj = ix.handle_interaction(
            payload, PUBLIC.hex(), sig, ts, body, spawn=jobs.append)
        self.assertLess(time.time() - start, 1.0)
        self.assertEqual((status, obj["type"]), (200, 4))
        first = obj["data"]["content"]
        self.assertIn("Lagi dicek", first)
        self.assertIn("bukan hasil akhir", first)
        self.assertNotIn("BELUM ADA TANDA BAHAYA", first)
        self.assertNotIn("pasti aman", first.lower())
        self.assertEqual(len(jobs), 1)  # hasil akhir tetap menyusul

    def test_cek_empty_text_direct_guidance_no_job(self):
        payload = {
            "type": 2, "application_id": "1234567890", "token": "tok-test",
            "data": {"name": "cek", "options": [{
                "name": "pesan", "value": "  "}]},
        }
        body, sig, ts = signed(payload)
        jobs = []
        status, obj = ix.handle_interaction(
            payload, PUBLIC.hex(), sig, ts, body, spawn=jobs.append)
        self.assertEqual((status, obj["type"]), (200, 4))
        self.assertEqual(jobs, [])


if __name__ == "__main__":
    unittest.main()


class BilingualInteractionTest(unittest.TestCase):
    def _run(self, text, lang=None):
        options = [{"name": "pesan", "value": text}]
        if lang:
            options.append({"name": "lang", "value": lang})
        payload = {"type": 2, "application_id": "1234567890",
                   "token": "tok-test",
                   "data": {"name": "cek", "options": options}}
        body, sig, ts = signed(payload)
        jobs, sent = [], []

        class FakeResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_opener(req, timeout=None):
            sent.append(parse_followup(req))
            return FakeResp()

        def checker(text, lang=None):
            return cd.check_message(text, use_rdap=False, use_ai=False,
                                    use_tavily=False,
                                    use_redirect_check=False, lang=lang)

        status, obj = ix.handle_interaction(
            payload, PUBLIC.hex(), sig, ts, body,
            spawn=jobs.append, checker=checker, opener=fake_opener)
        self.assertEqual((status, obj["type"]), (200, 4))
        jobs[0]()
        return obj["data"]["content"], sent[0]["content"]

    def test_english_message_english_reply(self):
        first, final = self._run(
            "Congratulations! You won a prize, claim now and enter "
            "your verification code at paypa1.com")
        self.assertIn("Checking", first)
        self.assertIn("DANGER", first)
        self.assertIn("DANGER", final)
        self.assertIn("risk score", final)

    def test_lang_option_forces_language(self):
        first, final = self._run(
            "Congratulations! You won a prize, claim now at paypa1.com",
            lang="id")
        self.assertIn("Lagi dicek", first)
        self.assertIn("BAHAYA", final)
        first, final = self._run(
            "Selamat anda menang hadiah, klaim di bri-hadiah.example",
            lang="en")
        self.assertIn("Checking", first)
        self.assertIn("DANGER", final)

    def test_register_command_has_lang_option(self):
        import register_command
        options = {o["name"]: o for o in register_command.COMMAND["options"]}
        self.assertIn("lang", options)
        values = {c["value"] for c in options["lang"]["choices"]}
        self.assertEqual(values, {"auto", "id", "en"})


class MemeFollowupTest(unittest.TestCase):
    """Meme satpam sesuai vonis, di bawah teks skor, fallback teks."""

    class FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _verdict(self, score, incomplete=False):
        return cd.Verdict(score=score, label=cd.label_for(score),
                          urls=[], findings=[], layers=[],
                          incomplete=incomplete, lang="id")

    def test_meme_choice_matrix(self):
        cases = [
            (self._verdict(100), ix.MEME_BAHAYA),
            (self._verdict(85, incomplete=True), ix.MEME_BAHAYA),
            (self._verdict(40), ix.MEME_HATI_HATI),
            (self._verdict(40, incomplete=True), ix.MEME_TIDAK_LENGKAP),
            (self._verdict(0), ix.MEME_BELUM_ADA_TANDA_BAHAYA),
            (self._verdict(0, incomplete=True), ix.MEME_TIDAK_LENGKAP),
        ]
        for verdict, expected in cases:
            self.assertEqual(
                ix.meme_filename_for_verdict(verdict), expected,
                f"score={verdict.score} incomplete={verdict.incomplete}")

    def test_meme_files_exist_and_small(self):
        for name in ix.MEME_FILES:
            data = ix._load_meme(name)
            self.assertIsNotNone(data, name)
            self.assertLess(len(data), 300 * 1024, name)

    def test_send_followup_multipart_embed_below_content(self):
        sent = []

        def fake_opener(req, timeout=None):
            sent.append(req)
            return self.FakeResp()

        ok = ix.send_followup(
            "123", "tok", "🔴 **BAHAYA** (skor risiko 100/100)",
            opener=fake_opener, meme_filename=ix.MEME_BAHAYA)
        self.assertTrue(ok)
        self.assertEqual(len(sent), 1)
        req = sent[0]
        self.assertEqual(req.get_method(), "PATCH")
        self.assertIn("multipart/form-data",
                      req.get_header("Content-type"))
        payload = parse_followup(req)
        # Teks skor tetap content (di atas), meme embed gambar di bawah.
        self.assertIn("BAHAYA", payload["content"])
        self.assertEqual(payload["embeds"], [{
            "image": {"url": "attachment://meme-bahaya.webp"}}])
        self.assertEqual(payload["attachments"],
                         [{"id": 0, "filename": "meme-bahaya.webp"}])
        self.assertEqual(payload["allowed_mentions"], {"parse": []})
        # Part files[0] berisi byte webp asli.
        self.assertIn(b'name="files[0]"; filename="meme-bahaya.webp"',
                      req.data)
        self.assertIn(ix._load_meme(ix.MEME_BAHAYA), req.data)

    def test_missing_meme_falls_back_to_text(self):
        sent = []

        def fake_opener(req, timeout=None):
            sent.append(req)
            return self.FakeResp()

        with tempfile.TemporaryDirectory() as tmp:
            ok = ix.send_followup(
                "123", "tok", "hasil", opener=fake_opener,
                meme_filename=ix.MEME_BAHAYA, meme_dir=Path(tmp))
        self.assertTrue(ok)
        self.assertEqual(len(sent), 1)
        self.assertIn("application/json",
                      sent[0].get_header("Content-type"))
        payload = parse_followup(sent[0])
        self.assertEqual(payload["content"], "hasil")
        self.assertNotIn("embeds", payload)

    def test_multipart_failure_retries_text_only(self):
        sent = []

        def flaky_opener(req, timeout=None):
            sent.append(req)
            if len(sent) == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 400, "bad request", None, io.BytesIO())
            return self.FakeResp()

        ok = ix.send_followup(
            "123", "tok", "hasil", opener=flaky_opener,
            meme_filename=ix.MEME_HATI_HATI)
        self.assertTrue(ok)
        self.assertEqual(len(sent), 2)
        self.assertIn("multipart/form-data",
                      sent[0].get_header("Content-type"))
        self.assertIn("application/json",
                      sent[1].get_header("Content-type"))
        self.assertEqual(parse_followup(sent[1])["content"], "hasil")

    def test_process_picks_meme_from_verdict(self):
        sent = []

        def fake_opener(req, timeout=None):
            sent.append(req)
            return self.FakeResp()

        def checker(text, lang=None):
            return self._verdict(0, incomplete=True)

        ok = ix.process_and_followup(
            "123", "tok", "halo", checker=checker, opener=fake_opener)
        self.assertTrue(ok)
        payload = parse_followup(sent[0])
        self.assertEqual(
            payload["embeds"][0]["image"]["url"],
            "attachment://meme-tidak-lengkap.webp")

    def test_process_internal_error_uses_incomplete_meme(self):
        sent = []

        def fake_opener(req, timeout=None):
            sent.append(req)
            return self.FakeResp()

        def checker(text, lang=None):
            raise RuntimeError("boom")

        ok = ix.process_and_followup(
            "123", "tok", "halo", checker=checker, opener=fake_opener)
        self.assertTrue(ok)
        payload = parse_followup(sent[0])
        self.assertIn("tidak lengkap", payload["content"])
        self.assertEqual(
            payload["embeds"][0]["image"]["url"],
            "attachment://meme-tidak-lengkap.webp")
