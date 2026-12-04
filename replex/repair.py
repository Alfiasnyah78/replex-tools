"""Engine repair. Tiap repairer: fn(data, notes, ctx) -> bytes."""
import io, json, os, re, shutil, sqlite3, struct, subprocess, tempfile, zipfile, zlib
from . import report as rpt
from . import signatures as sg
from .structure import analyze, explain

class RepairError(Exception):
    pass

def _valid_chunk_type(t):
    return bool(re.fullmatch(rb"[A-Za-z]{4}", t))

# ------------------------------------------------------------------ PNG
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_TYPES = (b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP",
             b"sBIT", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"iTXt", b"tEXt", b"zTXt", b"eXIf")
PNG_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}

def _png_chunk(ctype, body):
    return struct.pack(">I", len(body)) + ctype + body + struct.pack(">I", zlib.crc32(ctype + body))

def _png_find_start(d):
    """Cari offset awal payload PNG (chunk pertama) di file yang signature-nya rusak."""
    n = len(d)
    limit = min(n - 12, 65536)
    for p in range(0, max(0, limit)):
        if p + 12 <= n:
            t = d[p + 4:p + 8]
            if t in PNG_TYPES:
                ln = struct.unpack(">I", d[p:p + 4])[0]
                end = p + 8 + ln
                if end + 4 <= n and zlib.crc32(t + d[p + 8:end]) == struct.unpack(">I", d[end:end + 4])[0]:
                    return p
        if p + 33 <= n and struct.unpack(">I", d[p:p + 4])[0] == 13 and _png_plausible_ihdr(d[p + 8:p + 21]):
            return p
    return -1

def _png_next_chunk(d, start):
    """Cari awal chunk valid berikutnya (CRC benar) mulai offset start."""
    n = len(d)
    q = start
    while q + 12 <= n:
        t = d[q + 4:q + 8]
        if _valid_chunk_type(t):
            ln = struct.unpack(">I", d[q:q + 4])[0]
            end = q + 8 + ln
            if end + 4 <= n and zlib.crc32(t + d[q + 8:end]) == struct.unpack(">I", d[end:end + 4])[0]:
                return q
        q += 1
    return -1

def _png_plausible_ihdr(body):
    if len(body) != 13:
        return False
    w, h, depth, ctype, comp, filt, inter = struct.unpack(">IIBBBBB", body)
    return (0 < w <= 1_000_000 and 0 < h <= 1_000_000 and depth in (1, 2, 4, 8, 16)
            and ctype in PNG_CHANNELS and comp == 0 and filt == 0 and inter in (0, 1))

def _png_repair_data(ctype, body, want_crc, max_len=48):
    """Cari kerusakan 1-2 byte pada chunk kecil dengan bantuan CRC asli."""
    if len(body) > max_len:
        return None
    b = bytearray(body)
    for i in range(len(b)):
        old = b[i]
        for v in range(256):
            if v == old:
                continue
            b[i] = v
            if zlib.crc32(ctype + bytes(b)) == want_crc:
                return bytes(b)
        b[i] = old
    if len(b) <= 12:
        for i in range(len(b)):
            for j in range(i + 1, len(b)):
                oi, oj = b[i], b[j]
                for vi in range(256):
                    if vi == oi:
                        continue
                    b[i] = vi
                    for vj in range(256):
                        if vj == oj:
                            continue
                        b[j] = vj
                        if zlib.crc32(ctype + bytes(b)) == want_crc:
                            return bytes(b)
                b[i], b[j] = oi, oj
    return None

def _png_resolve_chunk(d, pos, first=False):
    """Pulihkan satu chunk walau panjang, tipe, data, atau CRC-nya rusak."""
    n = len(d)
    if pos + 8 > n:
        return None
    ln0 = struct.unpack(">I", d[pos:pos + 4])[0]
    t0 = d[pos + 4:pos + 8]

    lengths = []
    if pos + 12 + ln0 <= n:
        lengths.append(ln0)
    q = _png_next_chunk(d, pos + 9)
    if q > pos + 12:
        lengths.append(q - pos - 12)
        # kandidat tambahan: chunk IDAT/IEND berikutnya walau CRC-nya ikut rusak
        for marker in (b"IDAT", b"IEND"):
            j = d.find(marker, pos + 9)
            if j > pos + 12:
                lengths.append(j - 4 - pos - 12)

    type_order = []
    if _valid_chunk_type(t0):
        type_order.append(t0)
    if first:
        type_order.append(b"IHDR")
    type_order += [t for t in PNG_TYPES if t not in type_order]

    seen = set()
    for ln in lengths:
        if ln < 0 or ln in seen:
            continue
        seen.add(ln)
        end = pos + 8 + ln
        body = d[pos + 8:end]
        crc = struct.unpack(">I", d[end:end + 4])[0]
        for t in type_order:
            if zlib.crc32(t + body) == crc:
                return t, ln, body, crc, end + 4
        if ln <= 48:
            for t in type_order:
                fixed = _png_repair_data(t, body, crc)
                if fixed is not None:
                    return t, ln, fixed, crc, end + 4
        # Fallback: header masih masuk akal walau CRC chunk ikut rusak.
        # IDAT besar nanti tetap divalidasi lewat decompress; CRC ditulis ulang.
        if first and _png_plausible_ihdr(body):
            return b"IHDR", ln, body, crc, end + 4
        if _valid_chunk_type(t0) and t0 in PNG_TYPES:
            return t0, ln, body, crc, end + 4
    return None

def _png_expected_raw(ihdr):
    if len(ihdr) != 13:
        return None
    w, h, depth, ctype, _c, _f, inter = struct.unpack(">IIBBBBB", ihdr)
    ch = PNG_CHANNELS.get(ctype)
    if not ch or inter != 0:
        return None
    stride = (w * ch * depth + 7) // 8 + 1
    return h * stride

def _png_partial_inflate(stream):
    """Dekompresi sebanyak mungkin walau stream deflate rusak/terpotong."""
    if len(stream) <= 2:
        return b""
    o, out = zlib.decompressobj(-15), bytearray()
    try:
        for i in range(2, len(stream), 256):
            out += o.decompress(stream[i:i + 256])
            if o.eof:
                break
    except zlib.error:
        pass
    return bytes(out)

def _png_fix_stream(stream, ihdr, notes):
    """Pastikan stream IDAT bisa didekompresi; perbaiki wrapper/zlib bila perlu."""
    raw, wrapped = None, True
    try:
        raw = zlib.decompress(stream)
    except Exception:
        wrapped = False
        if len(stream) > 2:
            o = zlib.decompressobj(-15)
            try:
                raw = o.decompress(stream[2:])
                if not o.eof:
                    raw = None
            except Exception:
                raw = None
    expected = _png_expected_raw(ihdr)
    if raw is None:
        # Jalan terakhir: selamatkan baris-baris piksel yang masih bisa di-inflate.
        partial = _png_partial_inflate(stream)
        if not partial:
            raise RepairError("Stream IDAT tidak bisa didekompresi; data piksel tidak bisa diselamatkan")
        raw = partial
        notes.append(f"Stream IDAT rusak: {len(partial)} byte piksel berhasil diselamatkan")
    if expected and len(raw) > expected:
        notes.append(f"Data piksel punya {len(raw) - expected} byte sisa -> dipotong sesuai IHDR")
        raw = raw[:expected]
    if expected and len(raw) < expected:
        # Pertahankan batas baris agar filter byte tetap sejajar.
        h = struct.unpack(">I", ihdr[4:8])[0] or 1
        stride = expected // h
        keep = (len(raw) // stride) * stride if stride else len(raw)
        raw = raw[:keep] + b"\x00" * (expected - keep)
        notes.append("Data piksel terpotong/rusak -> bagian yang hilang diisi hitam netral")
    if not wrapped or (expected and len(raw) != expected):
        notes.append("Wrapper zlib/adler32 IDAT diperbaiki ulang")
        return zlib.compress(raw, 9), raw
    return stream, raw

def _png_infer_ihdr(raw, chunks):
    """Tebak IHDR jika chunk IHDR hilang total, dari ukuran data hasil inflate."""
    n = len(raw)
    for ctype, bpp, depth in ((2, 3, 8), (6, 4, 8), (0, 1, 8), (4, 2, 8), (3, 1, 8)):
        for w in range(1, 20001):
            stride = (w * bpp * depth + 7) // 8 + 1
            if n % stride == 0:
                h = n // stride
                if 1 <= h <= 20000:
                    return struct.pack(">IIBBBBB", w, h, depth, ctype, 0, 0, 0)
    return None

def _png_structurally_ok(data):
    if data[:8] != PNG_SIG:
        return False
    pos, seen_iend, seen_ihdr = 8, False, False
    while pos + 12 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        t = data[pos + 4:pos + 8]
        end = pos + 8 + ln
        if not _valid_chunk_type(t) or end + 4 > len(data):
            return False
        if zlib.crc32(t + data[pos + 8:end]) != struct.unpack(">I", data[end:end + 4])[0]:
            return False
        seen_ihdr |= t == b"IHDR"
        if t == b"IEND":
            seen_iend = True
            break
        pos = end + 4
    return seen_ihdr and seen_iend

def repair_png(d, notes, ctx):
    # --- cari awal payload PNG walau signature/8 byte pertamanya rusak
    i = d.find(PNG_SIG)
    if i > 0:
        d = d[i:]; notes.append(f"Membuang {i} byte sampah sebelum signature")
    elif i < 0:
        p = _png_find_start(d)
        keep = -1
        if p >= 8:
            sig = d[p - 8:p]
            seen = sum(1 for a, b in zip(sig, PNG_SIG) if a == b)
            keep = p - 8 if (sig[:1] == b"\x89" or sig[4:6] == b"\r\n" or seen >= 5) else p
        elif p > 0:
            keep = p
        if keep > 0:
            notes.append(f"Membuang {keep} byte sampah sebelum data PNG")
            d = d[keep:]
        notes.append("Signature PNG ditulis ulang (8 byte)")

    # --- baca semua chunk, pulihkan header/data yang rusak
    chunks, pos, first = [], 8, True
    while pos + 8 <= len(d):
        r = _png_resolve_chunk(d, pos, first=first)
        if not r:
            q = _png_next_chunk(d, pos + 1)
            if q < 0:
                notes.append(f"Data setelah offset {pos} tidak bisa dibaca -> dibuang")
                break
            notes.append(f"Resync chunk: loncat dari offset {pos} ke {q}")
            pos = q
            continue
        t, ln, body, crc, nxt = r
        ln0 = struct.unpack(">I", d[pos:pos + 4])[0]
        t0 = d[pos + 4:pos + 8]
        if t != t0:
            notes.append(f"Tipe chunk @ {pos} rusak {t0!r} -> dipulihkan menjadi {t.decode(errors='replace')}")
        if ln != ln0:
            notes.append(f"Panjang chunk {t.decode(errors='replace')} @ {pos} salah ({ln0} -> {ln})")
        if zlib.crc32(t + body) != crc:
            notes.append(f"CRC chunk {t.decode(errors='replace')} @ {pos} diperbaiki")
        chunks.append((t, body))
        first = False
        pos = nxt
        if t == b"IEND":
            break

    # --- pastikan IHDR + IDAT ada dan stream-nya sehat
    ihdr = next((b for t, b in chunks if t == b"IHDR" and _png_plausible_ihdr(b)), None)
    idat_parts = [b for t, b in chunks if t == b"IDAT"]
    stream = b"".join(idat_parts)
    if not stream:
        raise RepairError("Chunk IDAT tidak ditemukan; tidak ada data gambar yang bisa diselamatkan")
    if ihdr is None:
        # coba dekompresi dulu untuk menebak dimensi/pixel format
        _s, raw = _png_fix_stream(stream, b"", notes)
        ihdr = _png_infer_ihdr(raw, chunks)
        if ihdr is None:
            raise RepairError("IHDR hilang dan dimensi gambar tidak bisa ditebak")
        notes.append(f"IHDR hilang -> direkonstruksi menjadi {struct.unpack('>II', ihdr[:8])[0]}x{struct.unpack('>II', ihdr[:8])[1]}")
    stream, _raw = _png_fix_stream(stream, ihdr, notes)

    # --- susun ulang file: IHDR, chunk tambahan, satu IDAT, IEND
    out = bytearray(PNG_SIG)
    out += _png_chunk(b"IHDR", ihdr)
    put_idat = False
    for t, body in chunks:
        if t in (b"IHDR", b"IEND"):
            continue
        if t == b"IDAT":
            if not put_idat:
                out += _png_chunk(b"IDAT", stream); put_idat = True
            continue
        out += _png_chunk(t, body)
    if not put_idat:
        out += _png_chunk(b"IDAT", stream)
    out += _png_chunk(b"IEND", b"")

    if not _png_structurally_ok(bytes(out)):
        raise RepairError("Hasil rebuild PNG masih tidak konsisten")
    notes.append("PNG direbuild: signature, chunk, panjang, dan CRC divalidasi ulang")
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

# ------------------------------------------------------------------ TIFF / ICO
TIF_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
TIF_NUM_FMT = {1: "B", 3: "H", 4: "I", 6: "b", 8: "h", 9: "i", 11: "f", 12: "d"}
TIF_SIGS = (b"II*\x00", b"MM\x00*")

def _tif_unpack(en, raw, typ, cnt):
    fmt = TIF_NUM_FMT.get(typ)
    if not fmt or cnt <= 0:
        return None
    need = struct.calcsize(en + fmt * cnt)
    if len(raw) < need:
        return None
    try:
        return list(struct.unpack(en + fmt * cnt, raw[:need]))
    except struct.error:
        return None

def _tif_pack(en, vals, typ):
    fmt = TIF_NUM_FMT.get(typ)
    return struct.pack(en + fmt * len(vals), *vals) if fmt and vals else b""

def repair_tif(d, notes, ctx):
    b = bytearray(d)
    if bytes(b[:4]) not in TIF_SIGS:
        found = [(d.find(s), s) for s in TIF_SIGS]
        found = [(o, s) for o, s in found if o >= 0]
        if found:
            off, sig = min(found)
            b = bytearray(d[off:])
            notes.append(f"Sampah {off} byte di depan dibuang")
        elif len(b) >= 8:
            b = bytearray(b"\x49\x49\x2a\x00" + d[4:])
            notes.append("Header TIFF tidak ditemukan; header little-endian dipasang")
        else:
            raise RepairError("File TIFF terlalu pendek")
    if len(b) < 8:
        raise RepairError("File TIFF terlalu pendek")
    en = "<" if b[:2] == b"II" else ">"
    expect = b"II*\x00" if en == "<" else b"MM\x00*"
    if bytes(b[:4]) != expect:
        b[2:4] = struct.pack(en + "H", 42)
        notes.append("Signature TIFF diperbaiki")
    off = struct.unpack(en + "I", b[4:8])[0]
    if not (8 <= off < len(b)):
        off = 8
        b[4:8] = struct.pack(en + "I", 8)
        notes.append("Offset IFD pertama diperbaiki -> 8")

    visited, ifds = set(), 0
    while off and off not in visited:
        if off + 2 > len(b):
            notes.append("IFD menunjuk di luar file -> rantai diputus")
            break
        visited.add(off); ifds += 1
        n = struct.unpack(en + "H", b[off:off + 2])[0]
        if n > 4096:
            notes.append(f"Jumlah entri IFD tidak wajar ({n}) -> rantai diputus")
            break
        pos = off + 2
        if pos + 12 * n + 4 > len(b):
            notes.append("IFD terpotong (tidak cukup byte)")
            break
        offsets_ent, counts_ent = None, None
        for k in range(n):
            epos = pos + 12 * k
            tag, typ, cnt = struct.unpack(en + "HHI", b[epos:epos + 8])
            unit = TIF_TYPE_SIZE.get(typ)
            if not unit or cnt <= 0 or cnt > 10_000_000:
                continue
            total = unit * cnt
            if total <= 4:
                vpos, raw = epos + 8, bytes(b[epos + 8:epos + 8 + total])
            else:
                vpos = struct.unpack(en + "I", b[epos + 8:epos + 12])[0]
                if vpos < 8 or vpos + total > len(b):
                    notes.append(f"Tag {tag}: data ({total} byte) di luar file")
                    continue
                raw = bytes(b[vpos:vpos + total])
            vals = _tif_unpack(en, raw, typ, cnt)
            if vals is None:
                continue
            if tag in (273, 324):
                offsets_ent = [vals, typ, vpos, total, epos]
            elif tag in (279, 325):
                counts_ent = [vals, typ, vpos, total, epos]

        if offsets_ent and counts_ent and len(offsets_ent[0]) == len(counts_ent[0]):
            ovals, otyp = offsets_ent[0], offsets_ent[1]
            cvals, ctyp, cpos, ctotal, cepos = counts_ent
            changed = False
            for i, o in enumerate(ovals):
                c = cvals[i]
                if o < 8 or o >= len(b):
                    notes.append(f"Strip/tile offset {i} tidak valid ({o})")
                    continue
                if c <= 0 or o + c > len(b):
                    cvals[i] = max(0, len(b) - o)
                    changed = True
            if changed:
                ctyp2 = ctyp
                raw = _tif_pack(en, cvals, ctyp2)
                target = cepos + 8 if ctotal <= 4 else cpos
                if len(raw) and target + len(raw) <= len(b):
                    b[target:target + len(raw)] = raw
                    notes.append("Strip/tile byte counts disesuaikan dengan ukuran file")

        npos = pos + 12 * n
        nxt = struct.unpack(en + "I", b[npos:npos + 4])[0]
        if nxt and (nxt < 8 or nxt >= len(b)):
            notes.append("Offset IFD berikutnya tidak valid -> rantai diputus")
            b[npos:npos + 4] = struct.pack(en + "I", 0)
            nxt = 0
        off = nxt

    if ifds == 0:
        raise RepairError("Tidak ada IFD TIFF yang bisa dibaca")
    notes.append(f"Struktur TIFF dipindai: {ifds} IFD")
    try:
        from PIL import Image, ImageFile
        ImageFile.LOAD_TRUNCATED_IMAGES = True
        im = Image.open(io.BytesIO(bytes(b)))
        im.load()
        notes.append(f"Pillow membaca gambar {im.width}x{im.height}")
    except Exception as e:
        notes.append(f"Pillow belum bisa membaca penuh: {e}")
    return bytes(b)

def _ico_dims(d, off):
    try:
        if d[off:off + 8] == b"\x89PNG\r\n\x1a\n" and d[off + 12:off + 16] == b"IHDR":
            return struct.unpack(">II", d[off + 16:off + 24])
        if struct.unpack("<I", d[off:off + 4])[0] == 40:
            w, h = struct.unpack("<ii", d[off + 4:off + 12])
            return w, max(0, h // 2)
    except struct.error:
        pass
    return None

def repair_ico(d, notes, ctx):
    if len(d) < 6:
        raise RepairError("File ICO terlalu pendek")
    b = bytearray(d)
    if bytes(b[:4]) != b"\x00\x00\x01\x00":
        b[0:4] = b"\x00\x00\x01\x00"
        notes.append("Header ICONDIR diperbaiki")

    cands = []
    i = 0
    while True:
        p = d.find(b"\x89PNG\r\n\x1a\n", i)
        if p < 0:
            break
        cands.append(p); i = p + 1
    i = 0
    while True:
        p = d.find(b"\x28\x00\x00\x00", i)
        if p < 0:
            break
        if p + 40 <= len(d):
            w, h = struct.unpack("<ii", d[p + 4:p + 12])
            planes = struct.unpack("<H", d[p + 12:p + 14])[0]
            if 0 < w <= 1024 and 0 < h <= 2048 and planes in (0, 1):
                cands.append(p)
        i = p + 1
    cands = sorted(set(cands))

    count = struct.unpack("<H", b[4:6])[0]
    if count == 0 or count > 256 or 6 + 16 * count > len(b):
        count = len(cands) or 1
        b[4:6] = struct.pack("<H", count)
        notes.append(f"Jumlah entri ICO diperbaiki -> {count}")
    hdr = 6 + 16 * count
    if hdr > len(b):
        raise RepairError("Header ICO melebihi ukuran file")

    used, changed = set(), 0
    for idx in range(count):
        base = 6 + 16 * idx
        off = struct.unpack("<I", b[base + 12:base + 16])[0]
        size = struct.unpack("<I", b[base + 8:base + 12])[0]
        if off < hdr or off >= len(b) or off in used:
            pick = next((c for c in cands if c >= hdr and c not in used), None)
            if pick is None:
                notes.append(f"Entri ICO {idx}: offset gambar tidak bisa dipulihkan")
                continue
            off = pick
        used.add(off)
        nxt = next((c for c in cands if c > off), None)
        limit = nxt if nxt else len(b)
        if d[off:off + 8] == b"\x89PNG\r\n\x1a\n":
            e = d.find(b"IEND", off)
            if e > 0:
                limit = min(limit, e + 8)
        if size <= 0 or off + size > len(b) or off + size > limit:
            size = max(0, limit - off)
            notes.append(f"Ukuran gambar ICO {idx} disesuaikan")
        dims = _ico_dims(d, off)
        if dims:
            W, H = dims
            nw = 0 if W >= 256 else max(1, min(255, W))
            nh = 0 if H >= 256 else max(1, min(255, H))
            if b[base] != nw or b[base + 1] != nh:
                b[base] = nw; b[base + 1] = nh; changed += 1
        ns, no = struct.pack("<I", size), struct.pack("<I", off)
        if bytes(b[base + 8:base + 12]) != ns or bytes(b[base + 12:base + 16]) != no:
            b[base + 8:base + 12] = ns
            b[base + 12:base + 16] = no
            changed += 1
    if changed:
        notes.append(f"Direktori ICO diperbaiki ({changed} field)")
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(bytes(b)))
        im.load()
        notes.append(f"Pillow membaca icon {im.width}x{im.height}")
    except Exception as e:
        notes.append(f"Pillow belum bisa membaca icon: {e}")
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
           "tif": repair_tif, "ico": repair_ico,
           "mp4": repair_media, "mkv": repair_media, "mp3": repair_media, "flac": repair_media, "ogg": repair_media}
RIFF_MEDIA_FALLBACK = {"avi"}

def _save_report(out_dir, base, report):
    try:
        with open(os.path.join(out_dir, base + ".report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    except OSError:
        pass

# ------------------------------------------------------------------ main
def repair_file(path, out_dir, force=None):
    os.makedirs(out_dir, exist_ok=True)
    data = open(path, "rb").read()
    original = data
    base, ext = os.path.splitext(os.path.basename(path)); ext = ext.lstrip(".").lower()
    before = analyze(path)
    notes, ctx = [], {"ext": ext}
    det, exp, loose = sg.detect(data), sg.by_ext(ext), sg.detect_loose(data, ext)
    if force:
        target = sg.by_key(force)
        if not target:
            return {"ok": False, "error": f"Tipe manual '{force}' tidak dikenal", "notes": notes, "before": before}
        ctx["ext"] = target["exts"][0]
    elif det:
        target = det
        if exp and exp["key"] != det["key"]:
            notes.append(f"Ekstensi .{ext} tidak cocok -> memakai tipe terdeteksi {det['name']}")
        ctx["ext"] = ext if ext in target["exts"] else target["exts"][0]
    elif loose:
        target = loose
        if exp and exp["key"] != loose["key"]:
            notes.append(f"Ekstensi .{ext} tidak cocok -> isi file terbaca sebagai {loose['name']}")
        notes.append(f"Header {target['name']} rusak, tipe dikenali dari struktur internal; engine akan merekonstruksi header")
        ctx["ext"] = ext if ext in target["exts"] else target["exts"][0]
    elif exp:
        target = exp
        hit = next(((o, s) for o, s in sg.scan(data, limit=min(len(data), 1 << 20), skip_zero=False, min_len=2)
                    if s["key"] == target["key"] and o > 0), None)
        if hit:
            data = data[hit[0]:]; notes.append(f"Signature ditemukan di offset {hit[0]}, byte sampah di depan dibuang")
        else:
            data = sg.restore_header(data, target); notes.append(f"Header {target['name']} dipulihkan (magic bytes ditulis ulang)")
        ctx["ext"] = ext if ext in target["exts"] else target["exts"][0]
    else:
        return {"ok": False, "error": "Tipe file tidak bisa ditentukan. Pilih tipe manual (force) atau gunakan Carve.", "notes": notes, "before": before}
    fn = ENGINES.get(target["key"])
    if not fn:
        out_name = f"{base}.fixed.{ctx['ext']}"
        open(os.path.join(out_dir, out_name), "wb").write(data)
        notes.append(f"Engine repair mendalam untuk {target['name']} belum tersedia; hanya header yang dipulihkan")
        report = rpt.build(before, None, original, data, target["key"], notes, partial=True)
        _save_report(out_dir, base, report)
        return {"ok": True, "partial": True, "output": os.path.join(out_dir, out_name), "notes": notes,
                "before": before, "after": None, "report": report}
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
    report = rpt.build(before, after, original, res, target["key"], notes)
    _save_report(out_dir, base, report)
    return {"ok": True, "output": out_path, "notes": notes, "before": before, "after": after,
            "fixed": after["health"] == "ok", "report": report}
