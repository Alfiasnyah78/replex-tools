"""Analisa forensik: signature, struktur internal, entropi, hexdump, carving."""
import hashlib, io, math, os, re, struct, zipfile, zlib
from . import signatures as sg

def hexdump(data, n=256, base=0):
    rows = []
    for i in range(0, min(len(data), n), 16):
        chunk = data[i:i + 16]
        rows.append({"off": base + i, "hex": [f"{b:02X}" for b in chunk],
                     "asc": "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)})
    return rows

def entropy(data):
    if not data:
        return 0.0
    c = [0] * 256
    for b in data:
        c[b] += 1
    n = len(data)
    return round(-sum(x / n * math.log2(x / n) for x in c if x), 3)

def _row(off, field, value, bad=False):
    return {"off": off, "field": field, "value": str(value), "bad": bad}

# ---------------------------------------------------------------- explainers
def _png(d):
    rows, notes = [], []
    if d[:8] != b"\x89PNG\r\n\x1a\n":
        notes.append("Signature PNG rusak")
    pos, iend, ihdr = 8, False, False
    while pos + 8 <= len(d) and len(rows) < 60:
        ln = struct.unpack(">I", d[pos:pos + 4])[0]; t = d[pos + 4:pos + 8]
        if not re.fullmatch(rb"[A-Za-z]{4}", t):
            notes.append(f"Tipe chunk tidak valid di offset {pos}"); rows.append(_row(pos, "chunk ???", "tipe rusak", True)); break
        end = pos + 8 + ln
        if end + 4 > len(d):
            notes.append(f"Chunk {t.decode()} terpotong (file truncated)"); rows.append(_row(pos, f"chunk {t.decode()}", f"len={ln} (terpotong)", True)); break
        ok = zlib.crc32(d[pos + 4:end]) == struct.unpack(">I", d[end:end + 4])[0]
        val = f"len={ln} crc={'OK' if ok else 'BAD'}"
        if t == b"IHDR" and ln == 13:
            ihdr = True
            w, h, bd, ct = struct.unpack(">IIBB", d[pos + 8:pos + 18]); val += f" | {w}x{h}, depth={bd}, colortype={ct}"
        rows.append(_row(pos, f"chunk {t.decode()}", val, not ok))
        if not ok:
            notes.append(f"CRC chunk {t.decode()} salah @ {pos}")
        pos = end + 4
        if t == b"IEND":
            iend = True; break
    if not ihdr: notes.append("IHDR tidak ditemukan / tidak valid")
    if not iend: notes.append("Chunk IEND hilang")
    return rows, notes

JPG_M = {0xD8: "SOI", 0xD9: "EOI", 0xE0: "APP0 (JFIF)", 0xE1: "APP1 (EXIF/XMP)", 0xDB: "DQT", 0xC0: "SOF0",
         0xC2: "SOF2 (progressive)", 0xC4: "DHT", 0xDA: "SOS", 0xDD: "DRI", 0xFE: "COM"}

def _jpg(d):
    rows, notes = [], []
    if d[:2] != b"\xff\xd8":
        notes.append("Marker SOI (FFD8) tidak ada di awal"); return rows, notes
    rows.append(_row(0, "SOI", "FFD8"))
    pos = 2
    while pos + 4 <= len(d) and len(rows) < 40:
        if d[pos] != 0xFF:
            notes.append(f"Marker tidak valid @ {pos}"); break
        m = d[pos + 1]; ln = struct.unpack(">H", d[pos + 2:pos + 4])[0]
        rows.append(_row(pos, JPG_M.get(m, f"FF{m:02X}"), f"len={ln}"))
        if m == 0xDA: break
        pos += 2 + ln
    if not d.rstrip(b"\x00").endswith(b"\xff\xd9"):
        notes.append("Marker EOI (FFD9) hilang di akhir file")
    return rows, notes

def _gif(d):
    rows, notes = [_row(0, "header", d[:6].decode("latin1"))], []
    if len(d) >= 13:
        w, h, fl = struct.unpack("<HHB", d[6:11]); rows.append(_row(6, "screen", f"{w}x{h}, flags=0x{fl:02X}"))
    if not d.endswith(b"\x3b"): notes.append("Trailer GIF (0x3B) hilang")
    return rows, notes

def _pdf(d):
    notes = []
    ver = re.match(rb"%PDF-(\d\.\d)", d)
    rows = [_row(0, "header", f"%PDF-{ver.group(1).decode()}" if ver else "rusak", not ver)]
    cnt = lambda p: len(re.findall(p, d))
    for lab, p in [("obj", rb"\d+\s+\d+\s+obj\b"), ("endobj", rb"endobj"), ("xref", rb"\nxref"), ("trailer", rb"trailer"),
                   ("startxref", rb"startxref"), ("%%EOF", rb"%%EOF"), ("/Catalog", rb"/Type\s*/Catalog"), ("/Encrypt", rb"/Encrypt")]:
        rows.append(_row(0, lab, cnt(p)))
    if not ver: notes.append("Header %PDF- rusak")
    if not cnt(rb"%%EOF"): notes.append("Marker %%EOF hilang (file terpotong)")
    if not cnt(rb"startxref"): notes.append("startxref/xref hilang -> perlu rebuild")
    if not cnt(rb"/Type\s*/Catalog"): notes.append("Catalog (Root) tidak terlihat")
    return rows, notes

def _zip(d):
    rows, notes, pos = [], [], 0
    while len(rows) < 60:
        pos = d.find(b"PK\x03\x04", pos)
        if pos < 0 or pos + 30 > len(d): break
        ver, flag, meth, mt, md, crc, cs, us, nl, el = struct.unpack("<HHHHHIIIHH", d[pos + 4:pos + 30])
        rows.append(_row(pos, "entry " + d[pos + 30:pos + 30 + nl].decode("utf-8", "replace"),
                         f"method={meth} comp={cs} size={us}"))
        pos += 4
    eocd = d.rfind(b"PK\x05\x06")
    rows.append(_row(max(eocd, 0), "EOCD", "ada" if eocd >= 0 else "HILANG", eocd < 0))
    if eocd < 0: notes.append("End Of Central Directory (EOCD) hilang -> perlu rebuild dari local header")
    else:
        try:
            with zipfile.ZipFile(io.BytesIO(d)) as z:
                bad = z.testzip()
                if bad: notes.append(f"CRC entri rusak: {bad}")
        except Exception as e:
            notes.append(f"Zip tidak bisa dibuka: {e}")
    return rows, notes

def _bmp(d):
    rows, notes = [], []
    if len(d) < 26: return rows, ["File terlalu pendek"]
    size, off = struct.unpack("<I", d[2:6])[0], struct.unpack("<I", d[10:14])[0]
    dib = struct.unpack("<I", d[14:18])[0]
    w, h = struct.unpack("<ii", d[18:26])
    rows += [_row(2, "file size", f"{size} (asli {len(d)})", size != len(d)), _row(10, "pixel offset", off),
             _row(14, "DIB size", dib), _row(18, "dimensi", f"{w}x{h}")]
    if size != len(d): notes.append("Field ukuran file tidak cocok")
    if off < 14 + dib or off > len(d): notes.append("Pixel offset tidak valid")
    return rows, notes

TIF_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}

def _tif(d):
    rows, notes = [], []
    if d[:4] not in (b"II*\x00", b"MM\x00*"):
        notes.append("Signature TIFF rusak / tidak dikenal"); return rows, notes
    en = "<" if d[:2] == b"II" else ">"
    off = struct.unpack(en + "I", d[4:8])[0]
    rows.append(_row(0, "header", ("little" if en == "<" else "big") + f"-endian, IFD0 @ {off}",
                     not (8 <= off < len(d))))
    visited, ifds = set(), 0
    while off and off not in visited and ifds < 8:
        visited.add(off); ifds += 1
        if off + 2 > len(d):
            notes.append("IFD menunjuk di luar file"); break
        n = struct.unpack(en + "H", d[off:off + 2])[0]
        if n > 4096:
            notes.append(f"Jumlah entri IFD tidak wajar ({n})"); break
        if off + 2 + 12 * n + 4 > len(d):
            notes.append("IFD terpotong"); break
        for k in range(min(n, 20)):
            epos = off + 2 + 12 * k
            tag, typ, cnt = struct.unpack(en + "HHI", d[epos:epos + 8])
            total = TIF_TYPE_SIZE.get(typ, 1) * cnt
            bad = False
            if total > 4:
                voff = struct.unpack(en + "I", d[epos + 8:epos + 12])[0]
                bad = voff < 8 or voff + total > len(d)
            rows.append(_row(epos, f"tag {tag}", f"type={typ} count={cnt}", bad))
            if bad:
                notes.append(f"Tag {tag} menunjuk data di luar file")
        npos = off + 2 + 12 * n
        nxt = struct.unpack(en + "I", d[npos:npos + 4])[0]
        badn = bool(nxt and (nxt < 8 or nxt >= len(d)))
        rows.append(_row(npos, "next IFD", nxt, badn))
        if badn:
            notes.append("Link IFD berikutnya tidak valid"); break
        off = nxt
    if ifds == 0:
        notes.append("Tidak ada IFD yang terbaca")
    return rows, notes

def _ico(d):
    rows, notes = [], []
    if len(d) < 6:
        return rows, ["File terlalu pendek"]
    if d[:4] != b"\x00\x00\x01\x00":
        notes.append("Header ICONDIR rusak")
    typ, count = struct.unpack("<HH", d[2:6])
    rows.append(_row(0, "ICONDIR", f"type={typ} count={count}", not (typ == 1 and 1 <= count <= 256)))
    if typ != 1 or count > 256:
        notes.append("Header ICONDIR tidak valid")
        return rows, notes
    for i in range(min(count, 32)):
        base = 6 + 16 * i
        if base + 16 > len(d):
            notes.append("Direktori ikon terpotong"); break
        w, h = d[base], d[base + 1]
        size, off = struct.unpack("<II", d[base + 8:base + 16])
        bad = off < 6 + 16 * count or off + size > len(d)
        rows.append(_row(base, f"entry {i}", f"{w or 256}x{h or 256} size={size} off={off}", bad))
        if bad:
            notes.append(f"Entri ikon {i} menunjuk di luar file")
    return rows, notes

def _riff(d):
    rows, notes = [], []
    if len(d) < 12: return rows, ["File terlalu pendek"]
    sz = struct.unpack("<I", d[4:8])[0]
    rows.append(_row(0, "RIFF", f"{d[8:12].decode('latin1')} size={sz} (harus {len(d) - 8})", sz != len(d) - 8))
    if sz != len(d) - 8: notes.append("Ukuran RIFF tidak cocok dengan ukuran file")
    pos = 12
    while pos + 8 <= len(d) and len(rows) < 40:
        cid, cs = d[pos:pos + 4], struct.unpack("<I", d[pos + 4:pos + 8])[0]
        bad = pos + 8 + cs > len(d)
        rows.append(_row(pos, f"chunk {cid.decode('latin1')}", f"size={cs}", bad))
        if bad: notes.append(f"Chunk {cid.decode('latin1')} melebihi akhir file"); break
        pos += 8 + cs + (cs & 1)
    return rows, notes

def _sqlite(d):
    rows, notes = [], []
    if len(d) < 100: return rows, ["Header < 100 byte"]
    ps = struct.unpack(">H", d[16:18])[0]; ps = 65536 if ps == 1 else ps
    pages = struct.unpack(">I", d[28:32])[0]
    okps = ps >= 512 and (ps & (ps - 1)) == 0
    rows += [_row(16, "page size", ps, not okps), _row(28, "page count (header)", pages),
             _row(0, "page count (aktual)", len(d) // ps if okps else "?"), _row(56, "text encoding", struct.unpack(">I", d[56:60])[0])]
    if not okps: notes.append("Page size tidak valid")
    elif len(d) % ps: notes.append("Ukuran file bukan kelipatan page size (truncated?)")
    return rows, notes

def _gz(d):
    rows, notes = [], []
    if len(d) < 10: return rows, ["Header terlalu pendek"]
    rows.append(_row(0, "header", f"method={d[2]} flags=0x{d[3]:02X} mtime={struct.unpack('<I', d[4:8])[0]}"))
    try:
        o = zlib.decompressobj(31); o.decompress(d)
        if not o.eof: notes.append("Stream GZIP terpotong (tanpa trailer)")
    except zlib.error as e:
        notes.append(f"Data deflate korup: {e}")
    return rows, notes

def _mp4(d):
    rows, notes, pos, seen = [], [], 0, []
    while pos + 8 <= len(d) and len(rows) < 40:
        sz, t = struct.unpack(">I", d[pos:pos + 4])[0], d[pos + 4:pos + 8]
        if not re.fullmatch(rb"[\x20-\x7e]{4}", t):
            notes.append(f"Box tidak valid @ {pos}"); break
        hdr = 8
        if sz == 1 and pos + 16 <= len(d): sz = struct.unpack(">Q", d[pos + 8:pos + 16])[0]; hdr = 16
        if sz == 0: sz = len(d) - pos
        bad = pos + sz > len(d)
        rows.append(_row(pos, f"box {t.decode()}", f"size={sz}", bad)); seen.append(t)
        if bad: notes.append(f"Box {t.decode()} terpotong"); break
        pos += max(sz, hdr)
    if b"moov" not in seen: notes.append("Box 'moov' (index) hilang -> video tidak bisa diputar")
    return rows, notes

EXPLAIN = {"png": _png, "jpg": _jpg, "gif": _gif, "pdf": _pdf, "zip": _zip, "bmp": _bmp, "wav": _riff, "avi": _riff,
           "webp": _riff, "sqlite": _sqlite, "gz": _gz, "mp4": _mp4, "tif": _tif, "ico": _ico}

def explain(data, key):
    fn = EXPLAIN.get(key)
    if not fn:
        return [], []
    try:
        return fn(data)
    except Exception as e:
        return [], [f"Parser gagal: {e}"]

# ---------------------------------------------------------------- analyze
def analyze(path):
    with open(path, "rb") as f:
        data = f.read()
    ext = os.path.splitext(path)[1].lstrip(".").lower()
    det, exp = sg.detect(data), sg.by_ext(ext)
    loose = None if det else sg.detect_loose(data, ext)
    issues = []
    key = det["key"] if det else (loose["key"] if loose else (exp["key"] if exp else None))
    if not det:
        issues.append("Signature di offset 0 tidak dikenali (header kemungkinan rusak / ada byte sampah di depan)")
        if loose:
            issues.append(f"Pola struktur {loose['name']} masih terdeteksi; header bisa direkonstruksi")
    if det and exp and det["key"] != exp["key"]:
        issues.append(f"Ekstensi .{ext} tidak cocok: isi file sebenarnya {det['name']}")
    rows, notes = explain(data, key) if key else ([], [])
    issues += notes
    embedded = [{"off": o, "key": s["key"], "name": s["name"]} for o, s in sg.scan(data, limit=64 * 1024 * 1024, min_len=3)[:30]]
    if not det and not loose and embedded:
        issues.append(f"Ditemukan signature {embedded[0]['name']} di offset {embedded[0]['off']} (bukan di awal)")
    sample = data[:2_000_000]
    ent = entropy(sample)
    shown = det or loose
    return {
        "name": os.path.basename(path), "size": len(data), "ext": ext,
        "detected": sg.public(det) if det else None,
        "probable": sg.public(loose) if loose else None,
        "expected": sg.public(exp) if exp else None,
        "engine": key, "supported": key in SUPPORTED if key else False,
        "header_hex": " ".join(f"{b:02X}" for b in data[:16]),
        "magic_len": sum(len(m) for _, m in shown["magic"]) if shown else 0,
        "hexdump": hexdump(data, 256), "entropy": ent,
        "entropy_hint": "terkompresi/terenkripsi" if ent > 7.5 else ("biner campuran" if ent > 5 else "teks / terstruktur"),
        "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data).hexdigest(),
        "structure": rows, "issues": issues, "health": "damaged" if issues else "ok",
        "embedded": embedded,
    }

SUPPORTED = {"png", "jpg", "gif", "bmp", "tif", "ico", "pdf", "zip", "gz", "wav", "avi", "webp", "sqlite", "mp4", "mkv", "mp3", "flac", "ogg"}

# ---------------------------------------------------------------- carving
def _end_png(d, s):
    i = d.find(b"IEND", s)
    return i + 8 if i > 0 else None
def _end_jpg(d, s):
    nxt = d.find(b"\xff\xd8\xff", s + 3); lim = nxt if nxt > 0 else len(d)
    i = d.rfind(b"\xff\xd9", s, lim)
    return i + 2 if i > 0 else None
def _end_pdf(d, s):
    nxt = d.find(b"%PDF-", s + 5); lim = nxt if nxt > 0 else len(d)
    i = d.rfind(b"%%EOF", s, lim)
    return i + 5 if i > 0 else None
def _end_zip(d, s):
    nxt = d.find(b"PK\x03\x04\x14\x00", s + 4)
    i = d.find(b"PK\x05\x06", s)
    while i > 0:
        if i + 22 <= len(d):
            cl = struct.unpack("<H", d[i + 20:i + 22])[0]
            return i + 22 + cl
        break
    return None
_END = {"png": _end_png, "jpg": _end_jpg, "pdf": _end_pdf, "zip": _end_zip}

def carve(path, out_dir):
    with open(path, "rb") as f:
        data = f.read()
    os.makedirs(out_dir, exist_ok=True)
    hits = [(0, sg.detect(data))] if sg.detect(data) else []
    hits += sg.scan(data, min_len=3, skip_zero=True)
    hits = [(o, s) for o, s in hits if s["key"] in ("png", "jpg", "gif", "pdf", "zip", "gz", "sqlite", "7z", "rar", "flac", "ogg", "wav", "avi", "webp", "bmp", "mp4", "mkv", "tif", "elf", "exe")]
    hits.sort(key=lambda x: x[0])
    offs = [o for o, _ in hits] + [len(data)]
    out, done = [], set()
    for idx, (o, s) in enumerate(hits):
        if (o, s["key"]) in done: continue
        done.add((o, s["key"]))
        fn = _END.get(s["key"]); end = fn(data, o) if fn else None
        if end is None or end <= o:
            end = next((x for x in offs if x > o), len(data))
        blob = data[o:end]
        if len(blob) < 32: continue
        ext = s["exts"][0]
        name = f"carved_{len(out):03d}_{o:#x}.{ext}"
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(blob)
        out.append({"file": name, "offset": o, "size": len(blob), "type": s["name"]})
    return out
