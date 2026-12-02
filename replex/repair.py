"""Engine repair. Tiap repairer: fn(data, notes, ctx) -> bytes."""
import io, os, re, shutil, sqlite3, struct, subprocess, tempfile, zipfile, zlib
from . import signatures as sg
from .structure import analyze, explain

class RepairError(Exception):
    pass

def _valid_chunk_type(t):
    return bool(re.fullmatch(rb"[A-Za-z]{4}", t))

# ------------------------------------------------------------------ PNG
PNG_SIG = b"\x89PNG\r\n\x1a\n"

def _bruteforce_ihdr(ihdr, want_crc):
    w, h = struct.unpack(">II", ihdr[:8]); rest = ihdr[8:]
    for nw in range(1, 20001):          # variasikan lebar
        if zlib.crc32(b"IHDR" + struct.pack(">II", nw, h) + rest) == want_crc:
            return nw, h
    for nh in range(1, 20001):          # variasikan tinggi
        if zlib.crc32(b"IHDR" + struct.pack(">II", w, nh) + rest) == want_crc:
            return w, nh
    return None

def repair_png(d, notes, ctx):
    i = d.find(PNG_SIG)
    if i > 0: d = d[i:]; notes.append(f"Membuang {i} byte sampah sebelum signature")
    elif i < 0: d = PNG_SIG + d[8:]; notes.append("Signature PNG ditulis ulang (8 byte)")
    out, pos, got_iend = bytearray(PNG_SIG), 8, False
    known = (b"IDAT", b"IEND", b"PLTE", b"tRNS", b"gAMA", b"pHYs", b"tEXt", b"iTXt", b"zTXt", b"sRGB", b"cHRM", b"bKGD")
    while pos + 8 <= len(d):
        ln = struct.unpack(">I", d[pos:pos + 4])[0]; t = d[pos + 4:pos + 8]
        if not _valid_chunk_type(t):
            nxt = min([j for j in (d.find(k, pos + 1) for k in known) if j > 0], default=-1)
            if nxt < 4: notes.append(f"Data setelah offset {pos} dibuang (chunk tidak bisa dibaca)"); break
            notes.append(f"Resync chunk: loncat dari {pos} ke {nxt - 4}"); pos = nxt - 4; continue
        end = pos + 8 + ln
        nxt_ok = end + 4 == len(d) or (end + 12 <= len(d) and _valid_chunk_type(d[end + 8:end + 12]))
        if end + 4 > len(d) or not nxt_ok:
            j = min([x for x in (d.find(b"IDAT", pos + 9), d.find(b"IEND", pos + 9)) if x > 0], default=-1)
            if j > 0 and t != b"IEND":
                body = d[pos + 8:j - 8]; notes.append(f"Panjang chunk {t.decode()} salah -> dihitung ulang ({ln} -> {len(body)})")
                ln, end = len(body), -1
            else:
                body = d[pos + 8:len(d)]
                if t == b"IDAT" and body:
                    notes.append(f"IDAT terpotong, {len(body)} byte data diselamatkan")
                    out += struct.pack(">I", len(body)) + t + body + struct.pack(">I", zlib.crc32(t + body))
                break
            out += struct.pack(">I", ln) + t + body + struct.pack(">I", zlib.crc32(t + body)); pos = j - 4; continue
        body, crc = d[pos + 8:end], struct.unpack(">I", d[end:end + 4])[0]
        calc = zlib.crc32(t + body)
        if crc != calc:
            if t == b"IHDR" and ln == 13:
                r = _bruteforce_ihdr(body, crc)
                if r:
                    body = struct.pack(">II", *r) + body[8:]; notes.append(f"IHDR: dimensi dipulihkan via brute-force CRC -> {r[0]}x{r[1]}")
                    calc = crc
            if calc != crc: notes.append(f"CRC chunk {t.decode()} @ {pos} diperbaiki")
            calc = zlib.crc32(t + body)
        out += struct.pack(">I", len(body)) + t + body + struct.pack(">I", calc)
        pos = end + 4
        if t == b"IEND": got_iend = True; break
    if not got_iend:
        out += struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND")); notes.append("Chunk IEND ditambahkan")
    return _pillow_guard(bytes(out), "PNG", notes)

# ------------------------------------------------------------------ JPEG / GIF / BMP
def repair_jpg(d, notes, ctx):
    i = d.find(b"\xff\xd8\xff")
    if i > 0: d = d[i:]; notes.append(f"Membuang {i} byte sampah di depan SOI")
    elif i < 0:
        m = min([j for j in (d.find(x) for x in (b"\xff\xe0", b"\xff\xe1", b"\xff\xdb", b"\xff\xc0")) if 0 <= j <= 64], default=-1)
        if m >= 0: d = b"\xff\xd8" + d[m:]; notes.append("Marker SOI hilang -> ditambahkan")
        else: d = b"\xff\xd8\xff\xe0" + d[4:]; notes.append("4 byte header ditimpa dengan FFD8FFE0")
    tail = d.rstrip(b"\x00")
    if not tail.endswith(b"\xff\xd9"):
        k = d.rfind(b"\xff\xd9")
        if k > len(d) * 0.9: d = d[:k + 2]; notes.append("Sampah setelah EOI dibuang")
        else: d = tail + b"\xff\xd9"; notes.append("EOI (FFD9) ditambahkan")
    elif len(tail) != len(d): d = tail
    return _pillow_guard(d, "JPEG", notes)

def repair_gif(d, notes, ctx):
    if d[:6] not in (b"GIF87a", b"GIF89a"): d = b"GIF89a" + d[6:]; notes.append("Header GIF89a ditulis ulang")
    if not d.endswith(b"\x3b"): d += b"\x3b"; notes.append("Trailer 0x3B ditambahkan")
    return _pillow_guard(d, "GIF", notes)

def repair_bmp(d, notes, ctx):
    b = bytearray(d)
    if b[:2] != b"BM": b[:2] = b"BM"; notes.append("Signature BM ditulis ulang")
    if len(b) < 54: raise RepairError("BMP terlalu pendek")
    dib = struct.unpack("<I", b[14:18])[0]
    if dib not in (12, 40, 52, 56, 108, 124): dib = 40; b[14:18] = struct.pack("<I", 40); notes.append("DIB header size diset 40")
    bpp = struct.unpack("<H", b[28:30])[0] if dib >= 40 else 24
    pal = (struct.unpack("<I", b[46:50])[0] or (1 << bpp)) * 4 if bpp <= 8 else 0
    off = struct.unpack("<I", b[10:14])[0]
    if off < 14 + dib or off > len(b): b[10:14] = struct.pack("<I", 14 + dib + pal); notes.append("Pixel offset dihitung ulang")
    if struct.unpack("<I", b[2:6])[0] != len(b): b[2:6] = struct.pack("<I", len(b)); notes.append("Ukuran file diperbaiki")
    return bytes(b)

def _pillow_guard(d, fmt, notes):
    try:
        from PIL import Image, ImageFile
    except ImportError:
        return d
    try:
        Image.open(io.BytesIO(d)).load(); return d
    except Exception:
        pass
    try:
        ImageFile.LOAD_TRUNCATED_IMAGES = True
        im = Image.open(io.BytesIO(d)); im.load(); buf = io.BytesIO()
        im.save(buf, fmt, **({"quality": 95} if fmt == "JPEG" else {}))
        notes.append("Data gambar korup/terpotong -> piksel yang bisa dibaca disimpan ulang (bagian rusak abu-abu/kosong)")
        return buf.getvalue()
    except Exception:
        return d
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = False

# ------------------------------------------------------------------ PDF
def repair_pdf(d, notes, ctx):
    i = d.find(b"%PDF-")
    if i > 0: d = d[i:]; notes.append(f"Membuang {i} byte sebelum header")
    elif i < 0: d = b"%PDF-1.7\n" + d; notes.append("Header %PDF- ditambahkan")
    with tempfile.TemporaryDirectory() as t:
        src, dst = os.path.join(t, "in.pdf"), os.path.join(t, "out.pdf")
        open(src, "wb").write(d)
        for tool, cmd in (("qpdf", ["qpdf", src, dst]),
                          ("gs", ["gs", "-q", "-dNOPAUSE", "-dBATCH", "-sDEVICE=pdfwrite", f"-sOutputFile={dst}", src])):
            if shutil.which(tool):
                try:
                    r = subprocess.run(cmd, capture_output=True, timeout=300)
                    if r.returncode in (0, 3) and os.path.exists(dst) and os.path.getsize(dst) > 100:
                        notes.append(f"Struktur PDF direkonstruksi dengan {tool}"); return open(dst, "rb").read()
                except Exception:
                    pass
    notes.append("qpdf/gs tidak tersedia/gagal -> rebuild xref manual")
    return _rebuild_pdf(d, notes)

def _rebuild_pdf(d, notes):
    objs = {}
    for m in re.finditer(rb"(?<![0-9])(\d+)\s+(\d+)\s+obj\b", d):
        objs[int(m.group(1))] = m.start()
    if not objs: raise RepairError("Tidak ada objek PDF yang bisa diselamatkan")
    starts = sorted(objs.values()); root = None
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"); offs = {}
    for n, s in sorted(objs.items()):
        nxt = next((x for x in starts if x > s), len(d))
        st = d.find(b"stream", s, nxt if nxt != len(d) else None)
        e = d.find(b"endobj", d.find(b"endstream", st) if st != -1 else s)
        if e == -1 or e > nxt and st == -1: e = -1
        seg = d[s:e + 6] if e != -1 else d[s:nxt].rstrip() + b"\nendobj"
        if re.search(rb"/Type\s*/Catalog", seg[:2000]): root = n
        offs[n] = len(out); out += re.sub(rb"^\d+\s+\d+\s+obj", b"%d 0 obj" % n, seg, count=1) + b"\n"
    if root is None: raise RepairError("Catalog (Root) PDF tidak ditemukan")
    size = max(objs) + 1; xr = len(out)
    out += b"xref\n0 %d\n" % size
    for n in range(size):
        out += (b"%010d 00000 n \n" % offs[n]) if n in offs else b"0000000000 65535 f \n"
    out += b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, root, xr)
    notes.append(f"{len(objs)} objek diselamatkan, xref + trailer dibangun ulang")
    return bytes(out)

# ------------------------------------------------------------------ ZIP family
def _inflate(buf):
    o, out = zlib.decompressobj(-15), bytearray()
    for i in range(0, len(buf), 2048):
        c = buf[i:i + 2048]
        try: out += o.decompress(c)
        except zlib.error: return bytes(out), None, False
        if o.eof: return bytes(out), i + len(c) - len(o.unused_data), True
    return bytes(out), None, False

def repair_zip(d, notes, ctx):
    try:
        with zipfile.ZipFile(io.BytesIO(d)) as z:
            if z.testzip() is None:
                notes.append("Struktur ZIP sudah valid"); _guess_zip_ext(z.namelist(), ctx); return d
    except Exception:
        pass
    entries, pos, partial = {}, d.find(b"PK\x03\x04"), 0
    if pos < 0: raise RepairError("Tidak ada local file header ZIP")
    while 0 <= pos <= len(d) - 30:
        pos = d.find(b"PK\x03\x04", pos)
        if pos < 0 or pos + 30 > len(d): break
        _, flag, meth, _, _, crc, cs, us, nl, el = struct.unpack("<HHHHHIIIHH", d[pos + 4:pos + 30])
        name = d[pos + 30:pos + 30 + nl].decode("utf-8" if flag & 0x800 else "cp437", "replace")
        st, nxt, content = pos + 30 + nl + el, pos + 4, b""
        if name.endswith("/"): pos = st; continue
        if meth == 0:
            if flag & 8 or cs == 0:
                e = min([x for x in (d.find(b"PK\x03\x04", st), d.find(b"PK\x01\x02", st), d.find(b"PK\x07\x08", st)) if x > 0], default=len(d))
                content = d[st:e]
            else: content = d[st:st + cs]
            nxt = st + len(content)
        elif meth == 8:
            content, used, ok = _inflate(d[st:])
            if ok: nxt = st + used
            else: partial += 1; nxt = st; notes.append(f"Entri '{name}' korup/terpotong, {len(content)} byte diselamatkan")
        else: notes.append(f"Entri '{name}' metode {meth} dilewati"); pos = st; continue
        entries[name] = content; pos = nxt
    if not entries: raise RepairError("Tidak ada entri yang bisa diekstrak")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, c in entries.items(): z.writestr(n, c)
    notes.append(f"Central directory dibangun ulang dari {len(entries)} local header ({partial} parsial)")
    _guess_zip_ext(list(entries), ctx)
    return buf.getvalue()

def _guess_zip_ext(names, ctx):
    if "[Content_Types].xml" in names:
        for p, e in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx")):
            if any(n.startswith(p) for n in names): ctx["ext"] = e; return
    if "mimetype" in names: ctx["ext"] = "odt"
    elif "META-INF/MANIFEST.MF" in names: ctx["ext"] = "jar"

def repair_gz(d, notes, ctx):
    if d[:3] != b"\x1f\x8b\x08": d = b"\x1f\x8b\x08" + d[3:]; notes.append("Header GZIP ditulis ulang")
    o, out = zlib.decompressobj(31), bytearray()
    for i in range(0, len(d), 4096):
        try: out += o.decompress(d[i:i + 4096])
        except zlib.error: notes.append("Stream korup: data setelah titik rusak hilang"); break
    if not out: raise RepairError("Tidak ada data yang bisa didekompres")
    notes.append(f"{len(out)} byte diselamatkan, GZIP dibuat ulang"); import gzip
    return gzip.compress(bytes(out))

# ------------------------------------------------------------------ RIFF / SQLite
def repair_riff(d, notes, ctx):
    b = bytearray(d)
    if b[:4] != b"RIFF": b[:4] = b"RIFF"; notes.append("Signature RIFF diperbaiki")
    if struct.unpack("<I", b[4:8])[0] != len(b) - 8: b[4:8] = struct.pack("<I", len(b) - 8); notes.append("Ukuran RIFF dihitung ulang")
    pos = 12
    while pos + 8 <= len(b):
        cid, cs = bytes(b[pos:pos + 4]), struct.unpack("<I", b[pos + 4:pos + 8])[0]
        if cid == b"data" and (cs == 0 or cs == 0xFFFFFFFF or pos + 8 + cs > len(b)):
            b[pos + 4:pos + 8] = struct.pack("<I", len(b) - pos - 8); notes.append("Ukuran chunk 'data' diperbaiki"); break
        if pos + 8 + cs > len(b): break
        pos += 8 + cs + (cs & 1)
    return bytes(b)

def repair_sqlite(d, notes, ctx):
    b = bytearray(d)
    if b[:16] != b"SQLite format 3\x00": b[:16] = b"SQLite format 3\x00"; notes.append("Header SQLite ditulis ulang")
    ps = struct.unpack(">H", b[16:18])[0]; ps = 65536 if ps == 1 else ps
    if ps < 512 or ps & (ps - 1):
        ps = next((p for p in (4096, 1024, 2048, 8192, 512, 16384, 32768) if len(b) % p == 0), 4096)
        b[16:18] = struct.pack(">H", ps); notes.append(f"Page size diperbaiki -> {ps}")
    b[28:32] = struct.pack(">I", max(1, len(b) // ps))
    with tempfile.TemporaryDirectory() as t:
        src, dst = os.path.join(t, "a.db"), os.path.join(t, "b.db")
        open(src, "wb").write(bytes(b))
        try:
            c = sqlite3.connect(src); o = sqlite3.connect(dst); n = 0
            for name, sql in c.execute("select name, sql from sqlite_master where type='table' and sql is not null").fetchall():
                try:
                    o.execute(sql); cur = c.execute(f'select * from "{name}"'); ph = ",".join("?" * len(cur.description))
                    while True:
                        try: r = cur.fetchone()
                        except sqlite3.Error: notes.append(f"Baris korup di tabel {name} dilewati"); break
                        if r is None: break
                        o.execute(f'insert into "{name}" values ({ph})', r); n += 1
                except sqlite3.Error as e: notes.append(f"Tabel {name}: {e}")
            o.commit(); o.close(); c.close(); notes.append(f"Database dibangun ulang ({n} baris)")
            return open(dst, "rb").read()
        except sqlite3.Error:
            notes.append("Isi DB tidak bisa dibaca; hanya header yang diperbaiki")
    return bytes(b)

# ------------------------------------------------------------------ media (ffmpeg)
def repair_media(d, notes, ctx):
    if not shutil.which("ffmpeg"): raise RepairError("ffmpeg tidak terpasang (gunakan Docker image Replex)")
    ext = ctx.get("ext") or "mp4"
    with tempfile.TemporaryDirectory() as t:
        src, dst = os.path.join(t, "in." + ext), os.path.join(t, "out." + ext)
        open(src, "wb").write(d)
        cmd = ["ffmpeg", "-v", "error", "-y", "-err_detect", "ignore_err", "-fflags", "+genpts+discardcorrupt+igndts",
               "-i", src, "-map", "0:v?", "-map", "0:a?", "-c", "copy"] + (["-movflags", "+faststart"] if ext in ("mp4", "mov", "m4a") else []) + [dst]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        if not os.path.exists(dst) or os.path.getsize(dst) < 512:
            raise RepairError("ffmpeg gagal: " + (r.stderr.strip().splitlines() or ["tidak ada output"])[-1])
        notes.append("Container di-remux ulang oleh ffmpeg (stream copy, tanpa re-encode)")
        return open(dst, "rb").read()

ENGINES = {"png": repair_png, "jpg": repair_jpg, "gif": repair_gif, "bmp": repair_bmp, "pdf": repair_pdf, "zip": repair_zip,
           "gz": repair_gz, "wav": repair_riff, "avi": repair_riff, "webp": repair_riff, "sqlite": repair_sqlite,
           "mp4": repair_media, "mkv": repair_media, "mp3": repair_media, "flac": repair_media, "ogg": repair_media}
RIFF_MEDIA_FALLBACK = {"avi"}

# ------------------------------------------------------------------ main
def repair_file(path, out_dir, force=None):
    os.makedirs(out_dir, exist_ok=True)
    data = open(path, "rb").read()
    base, ext = os.path.splitext(os.path.basename(path)); ext = ext.lstrip(".").lower()
    before = analyze(path)
    notes, ctx = [], {"ext": ext}
    det = sg.detect(data); exp = sg.by_ext(ext)
    target = sg.by_key(force) if force else (det or exp)
    if not target:
        return {"ok": False, "error": "Tipe file tidak bisa ditentukan. Pilih tipe manual (force) atau gunakan Carve.", "notes": notes, "before": before}
    if det and not force and exp and det["key"] != exp["key"]:
        notes.append(f"Ekstensi .{ext} tidak cocok -> memakai tipe terdeteksi {det['name']}"); ctx["ext"] = det["exts"][0]
    elif not det:
        hit = next(((o, s) for o, s in sg.scan(data, limit=min(len(data), 1 << 20), skip_zero=False, min_len=2)
                    if s["key"] == target["key"] and o > 0), None)
        if hit: data = data[hit[0]:]; notes.append(f"Signature ditemukan di offset {hit[0]}, byte sampah di depan dibuang")
        else: data = sg.restore_header(data, target); notes.append(f"Header {target['name']} dipulihkan (magic bytes ditulis ulang)")
        ctx["ext"] = target["exts"][0] if not force else target["exts"][0]
    elif det["key"] == target["key"]:
        ctx["ext"] = ext if ext in target["exts"] else target["exts"][0]
    fn = ENGINES.get(target["key"])
    if not fn:
        out_name = f"{base}.fixed.{ctx['ext']}"
        open(os.path.join(out_dir, out_name), "wb").write(data)
        notes.append(f"Engine repair mendalam untuk {target['name']} belum tersedia; hanya header yang dipulihkan")
        return {"ok": True, "partial": True, "output": os.path.join(out_dir, out_name), "notes": notes, "before": before, "after": None}
    try:
        res = fn(data, notes, ctx)
    except RepairError as e:
        return {"ok": False, "error": str(e), "notes": notes, "before": before}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}", "notes": notes, "before": before}
    out_path = os.path.join(out_dir, f"{base}.repaired.{ctx['ext']}")
    n = 1
    while os.path.exists(out_path):
        out_path = os.path.join(out_dir, f"{base}.repaired{n}.{ctx['ext']}"); n += 1
    open(out_path, "wb").write(res)
    after = analyze(out_path)
    if not notes: notes.append("Tidak ada perubahan yang diperlukan")
    return {"ok": True, "output": out_path, "notes": notes, "before": before, "after": after, "fixed": after["health"] == "ok"}
