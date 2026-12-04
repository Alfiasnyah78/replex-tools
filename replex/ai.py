"""Asisten Replex: jawaban lokal berbasis kamus + dukungan LLM OpenAI-compatible opsional."""
import json
import os
import re
import urllib.error
import urllib.request

from . import signatures as sg

SYSTEM_PROMPT = (
    "Kamu adalah Replex AI, asisten forensik file repair berbahasa Indonesia. "
    "Jawab ringkas, praktis, dan akurat. Gunakan konteks analisa file bila tersedia. "
    "Jangan mengarang hasil repair. Jika data terlalu rusak, jelaskan opsi repair manual/hex, "
    "carve, atau pilih tipe manual. Format jawaban Markdown sederhana."
)

TIPS = {
    "png": "Engine PNG bisa memperbaiki signature, tipe chunk, panjang chunk, CRC, IEND, dan stream IDAT. Coba **Repair otomatis** dulu; kalau masih parsial, cek chunk yang ditandai lalu pakai hex editor.",
    "jpg": "JPEG diperbaiki dengan memulihkan SOI/EOI dan marker yang rusak. Kalau scan data terpotong, hasil bisa parsial dan bagian hilang disimpan ulang.",
    "gif": "GIF diperbaiki dari header/trailer; kerusakan blok gambar dalam bisa membuat sebagian frame hilang.",
    "bmp": "BMP diperbaiki lewat file header, DIB header, offset piksel, dan ukuran file.",
    "pdf": "PDF direkonstruksi dengan qpdf/ghostscript bila tersedia. Kalau tidak, xref dan trailer dibangun ulang dari objek yang masih terbaca.",
    "zip": "ZIP/DOCX/XLSX/PPTX dibangun ulang dari local file header. Entri yang terpotong diselamatkan sebagian; nama file tetap dipertahankan.",
    "gz": "GZIP didekompresi sampai titik rusak, lalu arsip baru dibuat dari data yang berhasil diselamatkan.",
    "sqlite": "SQLite diperbaiki dengan menulis ulang header/page size lalu menyalin tabel dan baris yang masih bisa dibaca ke database baru.",
    "wav": "WAV/RIFF diperbaiki dengan menghitung ulang ukuran RIFF dan chunk 'data'.",
    "avi": "AVI adalah RIFF; ukuran chunk dihitung ulang lalu bila perlu di-remux.",
    "webp": "WebP memakai container RIFF; ukuran chunk dan stream gambar divalidasi ulang.",
    "mp4": "MP4/MOV di-remux dengan ffmpeg. Box moov yang hilang total tidak bisa dipulihkan sempurna, tetapi stream yang terbaca bisa diselamatkan.",
    "mkv": "Matroska/WebM di-remux dengan ffmpeg untuk membangun ulang container.",
    "mp3": "MP3/audio di-remux dengan ffmpeg; frame yang rusak dilewati.",
    "flac": "FLAC di-remux dengan ffmpeg; metadata/frame rusak bisa membuat hasil parsial.",
    "ogg": "OGG di-remux dengan ffmpeg; page rusak dilewati.",
    "tif": "TIFF belum punya engine repair mendalam; header bisa dipulihkan lalu hasilnya divalidasi.",
}

TOPICS = [
    (("crc", "checksum"), "**CRC** adalah checksum 4 byte di akhir setiap chunk PNG. Kalau data berubah tapi CRC tidak, file dianggap korup. Replex menghitung ulang CRC dan, untuk chunk kecil, bisa menebak byte yang rusak dari CRC aslinya."),
    (("magic", "signature", "header"), "**Magic bytes / signature** adalah beberapa byte pertama yang menjadi identitas format. Contoh PNG: `89 50 4E 47 0D 0A 1A 0A`. Kalau signature rusak, Replex mencoba mengenali file dari struktur internal seperti `IHDR`/`IDAT` sebelum menulis ulang header."),
    (("hex", "manual", "editor"), "**Repair manual (hex)**: buka file, klik **Repair manual (hex)**, lompat ke offset yang dicurigai, ubah 2 digit hex per byte, tekan **Terapkan patch**, lalu jalankan **Repair otomatis** lagi. Salinan file asli tetap disimpan."),
    (("carve", "tertanam", "ekstrak"), "**Carve** memindai seluruh isi file untuk mencari signature file lain yang tertanam, lalu mengekstraknya. Cocok kalau file yang diupload sebenarnya berisi beberapa file atau ada data di belakang header rusak."),
    (("entropi", "entropy"), "**Entropi** mengukur kerapatan data 0–8. Nilai tinggi (>7.5) biasanya berarti data terkompresi/terenkripsi; nilai rendah berarti teks atau struktur yang lebih mudah dibaca."),
    (("force", "paksa tipe"), "Dropdown **Tipe** memaksa engine tertentu saat signature file tidak bisa dikenali. Gunakan hanya kalau kamu yakin format aslinya."),
    (("upload", "gagal upload", "maks", "ukuran"), "Batas upload default 512 MB. Kalau upload gagal, cek ukuran file, ekstensi, dan pastikan file tidak sedang dipakai proses lain. Setelah upload, analisa otomatis langsung berjalan."),
]

ALIASES = {
    "word": "docx", "excel": "xlsx", "powerpoint": "pptx", "office": "docx",
    "foto": "jpg", "gambar": "png", "image": "png", "photo": "jpg",
    "video": "mp4", "lagu": "mp3", "music": "mp3", "audio": "mp3",
    "database": "sqlite", "db": "sqlite", "archive": "zip", "arsip": "zip",
}


def _fmt_size(n):
    if n < 1024:
        return f"{n} B"
    if n < 1048576:
        return f"{n / 1024:.1f} KB"
    return f"{n / 1048576:.1f} MB"


def _unique_sigs():
    seen, out = set(), []
    for s in sg.SIGS:
        p = sg.public(s)
        k = (s["key"], p["magic_hex"])
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


SIGS = _unique_sigs()


def _find_sig(question):
    q = question.lower()
    tokens = set(re.findall(r"[a-z0-9]+", q))
    for a, b in ALIASES.items():
        if a in tokens:
            tokens.add(b)
    best, best_score = None, 0
    for s in SIGS:
        score = 0
        if s["key"] in tokens or s["key"] == q.strip():
            score += 6
        if s["key"] in q:
            score += 3
        for ext in s["exts"]:
            if ext in tokens:
                score += 4
            elif ext in q:
                score += 1
        for word in re.findall(r"[a-z0-9]+", s["name"].lower()):
            if len(word) > 2 and word in tokens:
                score += 2
        if s["cat"] in tokens:
            score += 1
        if score > best_score:
            best, best_score = s, score
    return best if best_score >= 3 else None


def _context_reply(ctx):
    name = ctx.get("name") or "file"
    typ = ctx.get("detected") or ctx.get("probable")
    lines = [f"**{name}** · {_fmt_size(int(ctx.get('size') or 0))}"]
    lines.append(f"Status: **{'sehat' if ctx.get('health') == 'ok' else 'rusak / anomali'}**")
    if typ:
        lines.append(f"Terdeteksi: **{typ.get('name')}** (`{typ.get('mime')}`)")
    elif ctx.get("ext"):
        lines.append(f"Ekstensi: `.{ctx['ext']}` (tipe belum yakin)")
    if ctx.get("issues"):
        lines.append("\n**Yang bermasalah:**")
        for issue in ctx["issues"][:8]:
            lines.append(f"• {issue}")
    else:
        lines.append("\nTidak ada masalah struktural yang terdeteksi.")
    engine = ctx.get("engine")
    if engine and engine in TIPS:
        lines.append(f"\n**Saran repair:** {TIPS[engine]}")
    elif engine:
        lines.append("\n**Saran:** coba **Repair otomatis**. Kalau engine mendalam belum tersedia, cek tipe manual atau gunakan hex editor.")
    else:
        lines.append("\n**Saran:** pilih tipe file manual di dropdown bila kamu yakin formatnya, atau gunakan **Carve** untuk mencari file tertanam.")
    if ctx.get("structure"):
        lines.append("\n**Struktur yang terbaca:**")
        for row in ctx["structure"][:6]:
            flag = " ⚠" if row.get("bad") else ""
            lines.append(f"• `0x{int(row.get('off', 0)):X}` {row.get('field')}: {row.get('value')}{flag}")
    return "\n".join(lines)


def _local_answer(question, context, history):
    q = question.lower().strip()
    suggestions = ["Apa itu magic bytes?", "Kenapa CRC error?", "Cara pakai hex editor?"]
    if context:
        suggestions = ["Apa arti masalah di file ini?", "Langkah repair paling aman?", "Kapan harus pakai hex manual?"]

    if re.fullmatch(r"(halo|hai|hi|hello|pagi|siang|malam|sore|assalamualaikum)[!. ]*", q):
        return ("Halo! Aku **Replex AI**. Aku bisa menjelaskan format file, membaca hasil analisa, "
                "dan memberi langkah repair yang aman. Upload file dulu kalau mau jawaban yang spesifik."), suggestions
    if any(x in q for x in ("siapa kamu", "kamu siapa", "apa ini", "bisa apa")) and len(q) < 40:
        return ("Aku **Replex AI**, asisten di dalam tool forensic file repair ini. Aku bisa:\n"
                "• menjelaskan signature dan struktur file\n"
                "• membaca masalah pada hasil analisa\n"
                "• menyarankan repair otomatis, hex manual, atau carve\n"
                "• menjelaskan CRC, magic bytes, entropi, dan chunk"), suggestions

    wants_context = context and (
        any(x in q for x in ("file", "ini", "analisa", "analisis", "rusak", "kenapa", "mengapa",
                             "gimana", "bagaimana", "repair", "perbaiki", "status", "masalah",
                             "error", "salah", "solusi", "langkah"))
        or q in ("cek", "analisa", "analisis", "status", "repair", "perbaiki", "gimana")
    )
    if wants_context:
        return _context_reply(context), suggestions

    sig = _find_sig(question)
    if sig:
        lines = [f"**{sig['name']}**", f"Ekstensi: `{', '.join(sig['exts'])}` · MIME: `{sig['mime']}`",
                 f"Magic bytes: `{sig['magic_hex']}` (offset {sig['magic_offset']})",
                 "", sig["desc"]]
        tip = TIPS.get(sig["key"])
        if tip:
            lines += ["", f"**Repair:** {tip}"]
        return "\n".join(lines), [f"Cara repair {sig['key'].upper()}?", "Kenapa file saya rusak?", "Apa itu CRC?"]

    for keys, text in TOPICS:
        if any(k in q for k in keys):
            return text, suggestions

    # kata kunci umum seputar repair
    if any(x in q for x in ("rusak", "corrupt", "tidak bisa dibuka", "gagal", "error")):
        return ("Langkah aman untuk file rusak:\n"
                "1. Upload file dan lihat tipe yang terdeteksi.\n"
                "2. Baca daftar **Yang bermasalah**; utamakan signature/header dulu.\n"
                "3. Klik **Repair otomatis**.\n"
                "4. Kalau masih parsial, buka **Repair manual (hex)** dan bandingkan byte bermasalah.\n"
                "5. Kalau file berisi data lain di dalamnya, coba **Carve**.\n\n"
                "Jangan menimpa file asli sebelum hasil repair diverifikasi."), suggestions

    return ("Aku siap bantu soal forensic file repair. Coba tanyakan hal seperti:\n"
            "• “Apa itu PNG dan bagaimana strukturnya?”\n"
            "• “Kenapa CRC chunk saya error?”\n"
            "• “Bagaimana cara repair file ZIP/DOCX?”\n"
            "• “Apa langkah aman memperbaiki file rusak?”\n\n"
            "Upload file juga bisa; aku akan membaca hasil analisanya sebagai konteks."), suggestions


def _remote_answer(question, context, history):
    key = os.environ.get("REPLEX_AI_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not key:
        return None
    base = os.environ.get("REPLEX_AI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("REPLEX_AI_MODEL", "gpt-4o-mini")
    context_text = json.dumps(context, ensure_ascii=False)[:8000] if context else "Tidak ada file yang sedang dianalisa."
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for h in (history or [])[-10:]:
        role = h.get("role")
        content = str(h.get("content", ""))[:3000]
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": f"Konteks analisa file:\n{context_text}\n\nPertanyaan: {question}"})
    body = json.dumps({"model": model, "messages": messages, "temperature": 0.4, "max_tokens": 1000}).encode()
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}
    # OpenRouter memakai dua header ini untuk atribusi (opsional).
    headers["HTTP-Referer"] = os.environ.get("REPLEX_AI_REFERER", "http://localhost:8989")
    headers["X-Title"] = os.environ.get("REPLEX_AI_TITLE", "Replex")
    req = urllib.request.Request(base + "/chat/completions", data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=45) as r:
        data = json.loads(r.read().decode())
    content = data["choices"][0]["message"].get("content")
    return content.strip() if content else None


def answer(question, context=None, history=None):
    """Return (reply, source, suggestions). Coba LLM online dulu, fallback ke mesin lokal."""
    question = (question or "").strip()[:4000]
    if not question:
        return "Pertanyaan masih kosong.", "local", []
    try:
        remote = _remote_answer(question, context, history)
        if remote:
            return remote, "ai", ["Jelaskan lebih detail", "Langkah repair berikutnya?", "Apa risikonya?"]
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError, json.JSONDecodeError):
        pass
    except Exception:
        pass
    reply, suggestions = _local_answer(question, context, history)
    return reply, "local", suggestions
