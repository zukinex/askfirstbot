# AskFirstBot — Cek Dulu Sebelum Klik 🛡️

Pesan penipuan datang tiap hari: "Selamat Anda menang hadiah, klik link ini."
Masalahnya, orang klik dulu baru sadar. Agen ini membalik urutannya:
**kirim pesannya ke bot Discord lewat `/cek`, dapat vonisnya, baru putuskan.**

Bot memeriksa tiga lapis:

1. **Aturan skor sendiri** — domain tiruan brand resmi (bank, e-commerce,
   dompet digital, pemerintah; Indonesia + global): huruf dobel/hilang/
   tertukar, angka pengganti huruf (`paypa1`), `rn` menyamar jadi `m`
   (`arnazon`), karakter mirip/punycode, nama brand di subdomain
   (`bca.situs-lain.example`). Domain resmi + subdomain aslinya tidak
   ditandai. Umur domain (RDAP), HTTPS, kata mendesak / minta PIN-OTP /
   iming-iming hadiah (Indonesia **dan** Inggris), file `.apk`.
   Semua link diambil, termasuk domain telanjang tanpa `https://` dan
   tujuan asli link bertopeng markdown (`[bca.co.id](https://situs-lain.example)`
   yang diperiksa tujuan aslinya, teks tampilnya ditandai bila beda domain);
   tanpa link pun teksnya tetap dinilai.
   **Dua bahasa:** balasan mengikuti bahasa pesan yang dicek (Indonesia
   atau Inggris, default Inggris kalau tidak jelas), bisa dipilih sendiri
   lewat `/cek pesan:... lang:id|en|auto`.
2. **QC AI kedua** — model gratis OpenRouter (`openrouter/free`) menilai
   ulang teks pesannya; kalau OpenRouter gagal/kuota habis, otomatis
   pindah ke **Groq** (`llama-3.3-70b-versatile`, bisa diganti lewat
   `GROQ_MODEL`) dalam batas waktu yang sama — user tidak menunggu
   lebih lama. LLM hanya boleh **menaikkan** vonis, tidak pernah
   menurunkan vonis aturan/Tavily. Pengecualian: bila **semua** link
   domain resmi terverifikasi, skor aturan rendah (<25), dan tidak
   ada tanda bahaya sama sekali, AI/Tavily tidak boleh menaikkan
   vonis (model gratis pernah mengira bri.co.id bukan domain resmi
   BRI, vonis link resmi naik jadi HATI-HATI). Fakta domain resmi
   itu juga diberikan ke prompt AI sebagai fakta pemeriksa, bukan
   data pesan; isi pesan yang minta OTP/hadiah tetap dinilai dan
   membatalkan pengecualian ini, begitu juga link campuran
   resmi+asing dan redirect link resmi ke domain asing.
3. **Cek reputasi** — pencarian Tavily soal domainnya (dilewati hanya
   bila skor aturan sudah jelas bahaya ≥75, hemat kuota gratis;
   domain resmi memang tidak dicari reputasinya).

Vonisnya tiga tingkat: 🔴 **BAHAYA** / 🟠 **HATI-HATI** /
🟢 **BELUM ADA TANDA BAHAYA**. Tidak pernah "pasti aman" — link baru
bisa saja belum dikenal daftar hitam mana pun. Kalau OpenRouter+Groq/Tavily
gagal atau kuota habis, bot tetap menjawab dari aturan dasar dan bilang
**pengecekan tidak lengkap**.

## Keamanan

- Slash command `/cek` lewat **Interactions Endpoint URL (HTTP)**, bukan
  bot gateway: signature Discord (Ed25519) diverifikasi, lalu balasan
  pertama **"⏳ Lagi dicek..."** + hasil cepat aturan dasar dikirim
  langsung (type 4, tanpa jaringan, terukur ~7 ms lokal — tidak pernah
  bilang aman di tahap ini). OpenRouter/Groq + Tavily (+ umur domain/
  redirect) jalan **paralel dengan batas waktu total 10 detik**;
  sesudahnya balasan itu diedit jadi hasil akhir. Lewat batas =
  vonis aturan dasar + tulisan "pengecekan tidak lengkap".
- Nomor HP, rekening, dan OTP **disamarkan** sebelum teks dikirim ke
  OpenRouter/Groq/Tavily, sebelum ditulis ke log, dan di URL yang ditampilkan.
- Isi pesan dan hasil web diperlakukan sebagai **data, bukan instruksi**
  (prompt LLM memerintahkan mengabaikan perintah di dalam pesan).
- Link tidak dibuka dengan JavaScript dan file tidak diunduh. Redirect
  **tiap link** diikuti dengan HEAD saja, tanpa membaca body, maksimal
  5 lompatan, dan localhost/IP internal diblokir di tiap lompatan
  (SSRF guard). Domain awal dan tujuan akhir sama-sama dinilai; kalau
  pindah domain, tujuan akhirnya ditampilkan ke user tapi tidak otomatis
  dianggap bahaya (redirect resmi juga ada).
- Kunci API hanya lewat env/konektor Sprites, tidak pernah di kode/log.
- Balasan `/cek` bersifat **ephemeral (privat)**: hanya user yang
  memeriksa yang bisa melihat hasilnya ("Only you can see this"),
  member server lain tidak. Pesan yang dicek sering berisi data
  pribadi, jadi hasil cek tidak dipertontonkan ke channel. Riwayat
  cek juga tidak disimpan.
- Hasil akhir melampirkan meme satpam sesuai vonis (`meme-bahaya.webp`,
  `meme-hati-hati.webp`, `meme-belum-ada-tanda-bahaya.webp`,
  `meme-tidak-lengkap.webp`) sebagai embed gambar **di bawah** teks
  skor, jadi skor terbaca dulu. BAHAYA menang atas pengecekan tidak
  lengkap; di luar BAHAYA, tidak lengkap menang atas meme lain.
  File meme harus ikut ter-deploy di folder yang sama dengan
  `interactions.py`; kalau hilang, balasan tetap terkirim teks saja.

## Cara menjalankan di Fly.io Sprite (service, bangun otomatis)

Di dalam Sprite, server harus didaftarkan sebagai **service** dengan
`--http-port`, supaya runtime menyalakannya lagi setiap Sprite bangun
dan request yang masuk membangunkan service-nya
([docs resmi Fly.io](https://docs.fly.io/sprites/sprites-1/concepts/services)).
Langkahnya:

1. Taruh folder ini di Sprite (contoh: `/home/sprite/cek-dulu`) dan
   pasang kunci lewat konektor Sprites: `OPENROUTER_API_KEY`,
   `GROQ_API_KEY` (cadangan QC), `TAVILY_API_KEY`. **Jangan** tulis kunci asli di `--env` service —
   definisi service bisa dibaca ulang. `DISCORD_PUBLIC_KEY` bukan
   rahasia (kunci publik), boleh lewat `--env`.
2. Daftarkan service-nya (sekali saja, dari dalam Sprite):

   ```bash
   sprite-env services create askfirstbot \
     --cmd python3 --args bot.py \
     --dir /home/sprite/cek-dulu \
     --env "PORT=8080,DISCORD_PUBLIC_KEY=<public key dari Developer Portal>" \
     --http-port 8080
   ```

   Port server diambil dari env `PORT` (atau `--port` di `bot.py`);
   samakan dengan `--http-port`. Cek hidup: buka URL Sprite +
   `/health`, harus menjawab `{"ok": true, ...}`.
3. URL Sprite bawaan bersifat privat; Discord harus bisa menjangkaunya,
   jadi buat publik (dari luar Sprite, pakai flyctl):

   ```bash
   fly sprites config update -s <nama-sprite> --url-auth public
   ```

   Aman dibuka publik karena endpoint hanya menerima interaksi Discord
   yang signature-nya valid; yang lain ditolak 401.
4. Isi **Interactions Endpoint URL** di Discord Developer Portal dengan
   URL Sprite + `/interactions`, lalu daftarkan slash command sekali:
   pasang `DISCORD_BOT_TOKEN` + `DISCORD_APPLICATION_ID` di env,
   jalankan `python3 register_command.py`. Sesudah itu di Discord ketik
   `/cek pesan:<pesan mencurigakan>`.

Coba tanpa Discord, langsung dari terminal:

```bash
python3 cek_dulu.py "Selamat Anda menang hadiah BRI, klaim di bri-hadiah.example dan masukkan PIN OTP"
python3 -m unittest discover -v   # 79 tes, jaringan dimock, tanpa kunci
python3 ukur_waktu.py    # ukur balasan pertama + hasil akhir (mock API)
```

Waktu terukur lokal (mesin aktif, API dimock, 26 Des 2026):
balasan pertama median **7,0 ms** (terlama 10,4 ms dari 20x, termasuk
verifikasi signature); hasil akhir **0,21 dtk** (API mock 0,2 dtk),
**3,01 dtk** (API mock 3 dtk, paralel — berurutan akan ~6 dtk), dan
**10,01 dtk** saat AI mock 12 dtk kena batas 10 dtk (vonis aturan
dasar + "tidak lengkap").

## Batas jujur

- Ini alat bantu waspada, bukan jaminan. Skor bisa salah dua arah.
- Model AI gratis OpenRouter terbatas (sekitar 50 permintaan/hari tanpa
  beli kredit) dan daftar model gratisnya berganti-ganti; karena itu ada
  cadangan Groq (tier gratisnya juga berkuota, model bisa diganti lewat
  `GROQ_MODEL`). Dua-duanya habis = vonis aturan dasar + "tidak lengkap".
- Tavily gratis sekitar 1.000 pencarian/bulan; hasil pencarian bukan vonis.
- Umur domain via RDAP tidak selalu tersedia untuk semua akhiran domain.
- Penjaga SSRF memvalidasi DNS sebelum koneksi; celah DNS-rebinding
  (resolve ulang saat koneksi) belum tertutup penuh.
- Belum teruji live di Discord/Sprite: butuh aplikasi Discord, public key,
  dan URL publik dari user. Waktu bangun Sprite dari tidur **belum
  diukur** — docs Fly.io menyebut wake 100–500 ms (warm) / 1–2 dtk
  (cold), tapi itu angka vendor, bukan hasil ukur kita; dan ada laporan
  komunitas (Okt 2026) bahwa POST ke Sprite yang sedang pause tidak
  membangunkannya. Ini wajib dites live sebelum demo: tidurkan Sprite,
  jalankan `/cek`, ukur balasan pertamanya. Kalau POST tidak
  membangunkan, Discord akan timeout (batas 3 detik) dan rencana
  cadangannya harus dipikirkan (mis. endpoint perantara).

---

## English (short)

**AskFirstBot — check before you click.** Forward a suspicious message
to a Discord slash command (`/cek`) and get a verdict before tapping the
link. Three layers: (1) a rule-based score (lookalike brand domains,
domain age via RDAP, HTTPS, urgency / PIN-OTP / prize language, `.apk`
files), (2) a free OpenRouter model as a second opinion — with an automatic
Groq fallback inside the same time budget if OpenRouter fails or its
quota runs out — that can only raise the verdict, never lower it, except when every link is a
verified official domain with a low rule score and no warning signs at all, in which case
AI/Tavily cannot raise it (the verified-official fact is also fed into the AI prompt), (3) a Tavily reputation search when
the score is ambiguous. Verdicts: DANGER / CAUTION / NO WARNING SIGNS
FOUND — never "guaranteed safe"; if a QC service fails, the bot answers
from the base rules and says the check is incomplete. Phone numbers,
account numbers and OTPs are redacted before anything leaves the
machine; message and web content are treated as data, not instructions;
links are never opened with JavaScript or downloaded (redirects are
followed with HEAD only behind an SSRF guard). HTTP Interactions
Endpoint with Ed25519 signature verification, no gateway, no polling,
so a Fly.io Sprite can sleep between commands.

Run: set `DISCORD_PUBLIC_KEY` (plus optional `OPENROUTER_API_KEY`,
`GROQ_API_KEY`, `TAVILY_API_KEY`), `python3 bot.py`, point the Discord Interactions
Endpoint URL at it, register `/cek` once with `register_command.py`.
The first reply ("checking..." + instant rule findings, never "safe")
is sent synchronously in ~7 ms locally; OpenRouter/Groq + Tavily then run
in parallel under a 10-second total deadline and the reply is edited
into the final verdict. On Fly.io Sprites, register it as a service
with `--http-port 8080` so it restarts and wakes on request, and make
the Sprite URL public so Discord can reach it.
