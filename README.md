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
