"""Database signature (magic bytes) + helper deteksi."""
import struct

def S(key, name, exts, magic, mime, cat, desc):
    return dict(key=key, name=name, exts=exts, magic=magic, mime=mime, cat=cat, desc=desc)

SIGS = [
    S("png", "PNG Image", ["png"], [(0, b"\x89PNG\r\n\x1a\n")], "image/png", "image",
      "8 byte signature, lalu chunk [len][type][data][CRC32]. Wajib diakhiri chunk IEND."),
    S("jpg", "JPEG Image", ["jpg", "jpeg", "jpe"], [(0, b"\xff\xd8\xff")], "image/jpeg", "image",
      "Diawali marker SOI FFD8, deretan marker FFxx [len], data scan, diakhiri EOI FFD9."),
    S("gif", "GIF Image", ["gif"], [(0, b"GIF89a")], "image/gif", "image",
      "Header GIF89a, Logical Screen Descriptor, blok data, trailer 0x3B."),
    S("gif", "GIF Image", ["gif"], [(0, b"GIF87a")], "image/gif", "image", "Header GIF87a."),
    S("bmp", "BMP Image", ["bmp"], [(0, b"BM")], "image/bmp", "image",
      "File header 14 byte (size, pixel offset) + DIB header."),
    S("tif", "TIFF Image", ["tif", "tiff"], [(0, b"II*\x00")], "image/tiff", "image", "TIFF little-endian."),
    S("tif", "TIFF Image", ["tif", "tiff"], [(0, b"MM\x00*")], "image/tiff", "image", "TIFF big-endian."),
    S("webp", "WebP Image", ["webp"], [(0, b"RIFF"), (8, b"WEBP")], "image/webp", "image", "Container RIFF tipe WEBP."),
    S("ico", "ICO Icon", ["ico"], [(0, b"\x00\x00\x01\x00")], "image/x-icon", "image", "Icon directory."),
    S("pdf", "PDF Document", ["pdf"], [(0, b"%PDF-")], "application/pdf", "document",
      "Header %PDF-x.y, objek N G obj..endobj, xref, trailer, startxref, %%EOF."),
    S("zip", "ZIP Archive (docx/xlsx/pptx/jar/apk/epub)", ["zip", "docx", "xlsx", "pptx", "odt", "ods", "jar", "apk", "epub"],
      [(0, b"PK\x03\x04")], "application/zip", "archive",
      "Local file header PK\\x03\\x04 per entri + Central Directory (PK\\x01\\x02) + EOCD (PK\\x05\\x06)."),
    S("gz", "GZIP", ["gz", "tgz"], [(0, b"\x1f\x8b\x08")], "application/gzip", "archive", "Header 10 byte + deflate + CRC32/ISIZE."),
    S("7z", "7-Zip", ["7z"], [(0, b"7z\xbc\xaf\x27\x1c")], "application/x-7z-compressed", "archive", "Signature header 32 byte."),
    S("rar", "RAR", ["rar"], [(0, b"Rar!\x1a\x07")], "application/vnd.rar", "archive", "RAR4/RAR5."),
    S("xz", "XZ", ["xz"], [(0, b"\xfd7zXZ\x00")], "application/x-xz", "archive", "XZ stream."),
    S("bz2", "BZip2", ["bz2"], [(0, b"BZh")], "application/x-bzip2", "archive", "BZip2 stream."),
    S("tar", "TAR", ["tar"], [(257, b"ustar")], "application/x-tar", "archive", "Magic 'ustar' di offset 257."),
    S("ole", "OLE2 (doc/xls/ppt/msi)", ["doc", "xls", "ppt", "msi"], [(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")],
      "application/x-ole-storage", "document", "Compound File Binary."),
    S("sqlite", "SQLite 3 Database", ["sqlite", "db", "sqlite3"], [(0, b"SQLite format 3\x00")],
      "application/vnd.sqlite3", "database", "Header 100 byte: page size @16, jumlah page @28."),
    S("wav", "WAV Audio", ["wav"], [(0, b"RIFF"), (8, b"WAVE")], "audio/wav", "audio", "RIFF/WAVE: fmt + data."),
    S("avi", "AVI Video", ["avi"], [(0, b"RIFF"), (8, b"AVI ")], "video/x-msvideo", "video", "RIFF/AVI."),
    S("mp3", "MP3 Audio", ["mp3"], [(0, b"ID3")], "audio/mpeg", "audio", "Tag ID3v2 lalu frame MPEG."),
    S("mp3", "MP3 Audio", ["mp3"], [(0, b"\xff\xfb")], "audio/mpeg", "audio", "Frame sync MPEG."),
    S("flac", "FLAC", ["flac"], [(0, b"fLaC")], "audio/flac", "audio", "Metadata block + frame."),
    S("ogg", "OGG", ["ogg", "oga", "ogv"], [(0, b"OggS")], "audio/ogg", "audio", "Page OggS."),
    S("mp4", "MP4/MOV (ISO BMFF)", ["mp4", "mov", "m4a", "m4v", "3gp"], [(4, b"ftyp")], "video/mp4", "video",
      "Rangkaian box [size][type]: ftyp, moov (index), mdat (data)."),
    S("mkv", "Matroska / WebM", ["mkv", "webm", "mka"], [(0, b"\x1a\x45\xdf\xa3")], "video/x-matroska", "video", "EBML header."),
    S("exe", "Windows PE", ["exe", "dll"], [(0, b"MZ")], "application/vnd.microsoft.portable-executable", "binary", "DOS header MZ + PE."),
    S("elf", "ELF", ["elf", "so"], [(0, b"\x7fELF")], "application/x-elf", "binary", "ELF header."),
]

# alias ekstensi -> key engine repair
EXT_ALIAS = {"jpeg": "jpg", "jpe": "jpg", "tiff": "tif", "docx": "zip", "xlsx": "zip", "pptx": "zip",
             "odt": "zip", "ods": "zip", "jar": "zip", "apk": "zip", "epub": "zip", "tgz": "gz",
             "mov": "mp4", "m4a": "mp4", "m4v": "mp4", "3gp": "mp4", "webm": "mkv", "mka": "mkv",
             "db": "sqlite", "sqlite3": "sqlite", "dll": "exe", "oga": "ogg", "ogv": "ogg"}

def public(sig):
    return {k: sig[k] for k in ("key", "name", "exts", "mime", "cat", "desc")} | \
           {"magic_hex": " ".join(f"{b:02X}" for _, m in sig["magic"] for b in m),
            "magic_offset": sig["magic"][0][0]}

def _sig_len(sig):
    return sum(len(m) for _, m in sig["magic"])

def match_at(data, sig, base=0):
    return all(data[base + off: base + off + len(m)] == m for off, m in sig["magic"])

def detect(data):
    """Return entry signature yang cocok di offset 0 (yang paling spesifik)."""
    hits = [s for s in SIGS if match_at(data, s)]
    return max(hits, key=_sig_len) if hits else None

def detect_loose(data, ext=None):
    """Deteksi tipe dari pola struktur internal saat magic byte di offset 0 rusak.

    Bila ``ext`` diberikan dan cocok dengan signature yang dikenal, ekstensi
    dipakai sebagai penentu terakhir setelah pola struktural yang kuat gagal.
    Ini mencegah file ICO dikira PNG hanya karena berisi gambar PNG tertanam.
    """
    head = data[:65536]
    # PNG: signature sebagian benar, atau ada chunk IHDR/IDAT yang masih terbaca
    if data[:1] == b"\x89" and any(m in head[:4096] for m in (b"IHDR", b"IDAT", b"IEND")):
        return by_key("png")
    if len(data) > 33:
        try:
            ln = struct.unpack(">I", data[8:12])[0]
            if ln == 13:
                w, h, depth, ctype, comp, filt, inter = struct.unpack(">IIBBBBB", data[16:29])
                if (0 < w <= 1_000_000 and 0 < h <= 1_000_000 and depth in (1, 2, 4, 8, 16)
                        and ctype in (0, 2, 3, 4, 6) and comp == 0 and filt == 0 and inter in (0, 1)):
                    return by_key("png")
        except struct.error:
            pass
    # TIFF: header endian parsial atau IFD yang masih masuk akal
    if len(data) >= 8 and data[:2] in (b"II", b"MM"):
        en = "<" if data[:2] == b"II" else ">"
        if data[2:4] in (b"*\x00", b"\x00*"):
            return by_key("tif")
        off = struct.unpack(en + "I", data[4:8])[0]
        if 8 <= off < len(data) - 2:
            n = struct.unpack(en + "H", data[off:off + 2])[0]
            if 0 < n <= 512 and off + 2 + 12 * n <= len(data):
                return by_key("tif")
    # ICO: ICONDIR valid (type=1, jumlah entri wajar)
    if len(data) >= 6 and struct.unpack("<H", data[2:4])[0] == 1:
        count = struct.unpack("<H", data[4:6])[0]
        if 0 < count <= 256 and 6 + 16 * count <= len(data):
            return by_key("ico")
    # magic kuat tepat di awal (header hanya sedikit bergeser / rusak)
    strong = [(b"PK\x03\x04", "zip"), (b"%PDF-", "pdf"), (b"\xff\xd8\xff", "jpg"),
              (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"SQLite format 3", "sqlite"),
              (b"fLaC", "flac"), (b"OggS", "ogg"), (b"RIFF", "wav")]
    for pat, key in strong:
        if data[:len(pat)] == pat:
            return by_key(key)
    # Ekstensi eksplisit menang atas pola tertanam yang lemah.
    if ext:
        exp = by_ext(ext)
        if exp:
            return exp
    patterns = [
        (b"IHDR", "png"), (b"IDAT", "png"), (b"IEND", "png"),
        (b"\xff\xd8", "jpg"), (b"\xff\xe0", "jpg"), (b"\xff\xdb", "jpg"), (b"\xff\xc0", "jpg"),
        (b"GIF8", "gif"), (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip"),
        (b"RIFF", "wav"), (b"SQLite format 3", "sqlite"), (b"OggS", "ogg"),
        (b"fLaC", "flac"), (b"ftyp", "mp4"), (b"moov", "mp4"), (b"mdat", "mp4"),
        (b"\x1a\x45\xdf\xa3", "mkv"),
    ]
    for pat, key in patterns:
        if pat in head[:4096]:
            return by_key(key)
    hits = scan(data[:4096], min_len=2, skip_zero=True)
    return hits[0][1] if hits else None

def by_key(key):
    return next((s for s in SIGS if s["key"] == key), None)

def by_ext(ext):
    ext = ext.lower().lstrip(".")
    key = EXT_ALIAS.get(ext, ext)
    return by_key(key) or next((s for s in SIGS if ext in s["exts"]), None)

def scan(data, limit=None, min_len=4, skip_zero=True):
    """Cari semua signature di seluruh buffer -> [(offset, sig)]."""
    view = data if limit is None else data[:limit]
    out = []
    for s in SIGS:
        if _sig_len(s) < min_len:
            continue
        off0, m0 = s["magic"][0]
        pos = 0
        while True:
            i = view.find(m0, pos)
            if i < 0:
                break
            base = i - off0
            if base >= 0 and match_at(data, s, base) and not (skip_zero and base == 0):
                out.append((base, s))
            pos = i + 1
    out.sort(key=lambda x: x[0])
    # dedupe: satu key per offset
    seen, res = set(), []
    for o, s in out:
        if (o, s["key"]) not in seen:
            seen.add((o, s["key"])); res.append((o, s))
    return res

def restore_header(data, sig):
    """Tulis ulang magic bytes ke offset yang benar (menimpa)."""
    b = bytearray(data)
    for off, m in sig["magic"]:
        if len(b) < off + len(m):
            b.extend(b"\x00" * (off + len(m) - len(b)))
        b[off:off + len(m)] = m
    return bytes(b)
