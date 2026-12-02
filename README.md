# REPLEX - forensic file repair

## Cara pakai
**Lokal (CLI interaktif)**
    pip install -r requirements.txt
    python -m replex                 # menu interaktif
    python -m replex repair file.png # langsung
    python -m replex web             # Web GUI di :8080

**Docker (disarankan, sudah termasuk qpdf, ghostscript, ffmpeg)**
    docker compose up -d --build replex-web     # Web GUI  -> http://localhost:8080
    docker compose run --rm replex-cli          # CLI interaktif (file di ./files)
