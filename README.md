# REPLEX - forensic file repair

## Cara pakai
**Lokal (CLI interaktif)**
    pip install -r requirements.txt
    python -m replex                 # menu interaktif
    python -m replex repair file.png # langsung
    python -m replex web             # Web GUI di :8080

**Docker (disarankan, sudah termasuk qpdf, ghostscript, ffmpeg)**
    docker compose up -d --build replex-web     # Web GUI  -> http://localhost:8989
    docker compose run --rm replex-cli          # CLI interaktif (file di ./files)

**Repair PNG mendalam**
Engine PNG membaca ulang seluruh chunk, memulihkan signature/tipe chunk/panjang
chunk/CRC yang rusak, menyatukan stream IDAT, memperbaiki wrapper zlib, lalu
memvalidasi hasilnya. File yang header-nya hancur total tetap bisa dipulihkan
selama data chunk masih terbaca.

**Repair manual dari Web GUI**
Setelah file diunggah, pilih **Repair manual (hex)** untuk membuka hex editor.
Ubah byte yang diinginkan, tekan **Terapkan patch**, lalu jalankan
**Repair otomatis** lagi. Salinan file asli disimpan di dalam job.

Hex editor sekarang mendukung:

- lompat ke offset hex/desimal
- pencarian hex atau teks dengan navigasi hasil
- undo/redo untuk edit yang belum disimpan
- **Diff vs asli** untuk melihat byte yang berubah
- **Pulihkan asli** untuk kembali ke salinan awal

**Repair report + confidence**
Setiap repair menghasilkan laporan berisi tingkat keyakinan (`tinggi` /
`sedang` / `parsial`), hash SHA-256 sebelum/sesudah, ukuran, jumlah byte yang
berubah, rentang before/after diff, langkah repair, dan sisa masalah. Laporan
bisa diunduh sebagai JSON dari Web GUI.

**Preview hasil repair**
Hasil repair gambar (PNG, JPEG, GIF, BMP, WebP, TIFF, ICO) langsung
ditampilkan sebagai pratinjau di Web GUI.

**Structure explorer**
Baris pada tabel **Struktur** dan daftar signature tertanam bisa diklik untuk
langsung melompat ke offset tersebut di hex editor.

**Engine baru: TIFF & ICO**
TIFF diperbaiki dengan memulihkan header/endianness, offset IFD, rantai IFD,
serta strip/tile offsets dan byte counts. ICO diperbaiki dengan membangun ulang
ICONDIR, jumlah entri, offset, ukuran, dan dimensi gambar.

**Kamus signature + pencarian**
Menu **Kamus signature** punya kotak pencarian untuk memfilter berdasarkan nama
tipe, ekstensi, magic bytes, kategori, atau deskripsi struktur.

**Chat AI**
Menu **Tanya AI** membuka asisten Replex. Tanpa konfigurasi, chat memakai mesin
pengetahuan lokal (kamus signature + hasil analisa file aktif). Untuk memakai
LLM OpenAI-compatible, set environment berikut:

    REPLEX_AI_API_KEY=sk-...
    REPLEX_AI_BASE_URL=https://api.openai.com/v1   # opsional
    REPLEX_AI_MODEL=gpt-4o-mini                    # opsional

Kalau file sedang dianalisa, konteks file otomatis dikirim ke asisten sehingga
jawabannya spesifik ke kondisi file tersebut.
