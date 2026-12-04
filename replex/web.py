"""Web GUI Replex (Flask)."""
import io, os, re, shutil, time, uuid, zipfile
from flask import Flask, Response, jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename
from . import ai
from . import report as rpt
from . import signatures as sg
from .repair import repair_file
from .structure import analyze, carve, hexdump

DATA = os.environ.get("REPLEX_DATA", "/tmp/replex_jobs")
os.makedirs(DATA, exist_ok=True)
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("REPLEX_MAX_MB", 512)) * 1024 * 1024
TTL = 3600

def _cleanup():
    now = time.time()
    for d in os.listdir(DATA):
        p = os.path.join(DATA, d)
        if os.path.isdir(p) and now - os.path.getmtime(p) > TTL:
            shutil.rmtree(p, ignore_errors=True)

def _job(jid):
    jid = secure_filename(str(jid or "")); d = os.path.join(DATA, jid)
    if not os.path.isdir(d): return None, None
    src = next((f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f))), None)
    return d, os.path.join(d, src) if src else None

def _chat_context(a):
    return {
        "name": a.get("name"), "size": a.get("size"), "ext": a.get("ext"),
        "detected": a.get("detected"), "probable": a.get("probable"),
        "expected": a.get("expected"), "engine": a.get("engine"),
        "health": a.get("health"), "issues": a.get("issues") or [],
        "header_hex": a.get("header_hex"), "entropy": a.get("entropy"),
        "structure": (a.get("structure") or [])[:10],
    }

@app.route("/")
def index():
    return render_template("index.html")

@app.post("/api/analyze")
def api_analyze():
    _cleanup()
    f = request.files.get("file")
    if not f or not f.filename: return jsonify(error="Tidak ada file"), 400
    jid = uuid.uuid4().hex[:12]; d = os.path.join(DATA, jid); os.makedirs(d)
    name = secure_filename(f.filename) or "file.bin"
    if "." not in name and "." in f.filename: name += "." + f.filename.rsplit(".", 1)[-1]
    path = os.path.join(d, name); f.save(path)
    a = analyze(path); a["id"] = jid
    return jsonify(a)

@app.post("/api/repair")
def api_repair():
    body = request.get_json(force=True); d, src = _job(body.get("id", ""))
    if not src: return jsonify(error="Job tidak ditemukan / kedaluwarsa"), 404
    r = repair_file(src, os.path.join(d, "out"), body.get("force") or None)
    if r.get("output"):
        name = os.path.basename(r["output"])
        r["download"] = f"/api/download/{os.path.basename(d)}/{name}"
        r["output_name"] = name
        if os.path.splitext(name)[1].lower() in (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".ico"):
            r["preview"] = f"/api/preview/{os.path.basename(d)}/{name}"
    r.pop("output", None)
    for k in ("before", "after"):
        if r.get(k): r[k] = {x: r[k][x] for x in ("health", "issues", "size", "sha256", "header_hex", "hexdump", "structure")}
    return jsonify(r)

@app.get("/api/hex/<jid>")
def api_hex(jid):
    d, src = _job(jid)
    if not src: return jsonify(error="Job tidak ditemukan / kedaluwarsa"), 404
    data = open(src, "rb").read()
    try:
        off = max(0, int(request.args.get("offset", 0)))
        length = max(16, min(16384, int(request.args.get("length", 512))))
    except ValueError:
        return jsonify(error="offset/length tidak valid"), 400
    if off > len(data): off = max(0, len(data) - length)
    return jsonify(id=jid, size=len(data), offset=off, length=length,
                   rows=hexdump(data[off:off + length], length, base=off))

@app.get("/api/source/<jid>")
def api_source(jid):
    d, src = _job(jid)
    if not src: return "not found", 404
    return send_file(src, as_attachment=True, download_name=os.path.basename(src))

@app.get("/api/hex/search/<jid>")
def api_hex_search(jid):
    d, src = _job(jid)
    if not src: return jsonify(error="Job tidak ditemukan / kedaluwarsa"), 404
    data = open(src, "rb").read()
    q = (request.args.get("q") or "").strip()
    mode = (request.args.get("mode") or "hex").lower()
    try:
        limit = max(1, min(1000, int(request.args.get("max", 200))))
    except ValueError:
        limit = 200
    if not q:
        return jsonify(error="Pola pencarian kosong"), 400
    try:
        if mode == "ascii":
            needle = q.encode("utf-8", "replace")
        else:
            cleaned = re.sub(r"[^0-9A-Fa-f]", "", q)
            if not cleaned or len(cleaned) % 2:
                return jsonify(error="Pola hex harus genap, contoh: 89 50 4E 47"), 400
            needle = bytes.fromhex(cleaned)
    except ValueError:
        return jsonify(error="Pola hex tidak valid"), 400
    matches, start = [], 0
    while len(matches) < limit:
        i = data.find(needle, start)
        if i < 0: break
        matches.append(i); start = i + 1
    return jsonify(matches=matches, count=len(matches), size=len(data),
                   length=len(needle), truncated=len(matches) >= limit)

@app.get("/api/hexdiff/<jid>")
def api_hexdiff(jid):
    d, src = _job(jid)
    if not src: return jsonify(error="Job tidak ditemukan / kedaluwarsa"), 404
    bak = os.path.join(d, ".original", os.path.basename(src))
    if not os.path.exists(bak):
        return jsonify(available=False, changed_bytes=0, range_count=0, ranges=[], length_current=os.path.getsize(src))
    a, b = open(bak, "rb").read(), open(src, "rb").read()
    return jsonify(available=True, **rpt.byte_diff(a, b))

@app.post("/api/restore")
def api_restore():
    body = request.get_json(force=True) or {}
    d, src = _job(body.get("id", ""))
    if not src: return jsonify(error="Job tidak ditemukan / kedaluwarsa"), 404
    bak = os.path.join(d, ".original", os.path.basename(src))
    if not os.path.exists(bak):
        return jsonify(error="Belum ada salinan asli untuk file ini"), 400
    shutil.copy2(bak, src)
    a = analyze(src); a["id"] = body.get("id"); a["restored"] = True
    return jsonify(a)

@app.get("/api/report/<jid>")
def api_report(jid):
    d, _ = _job(jid)
    if not d: return "not found", 404
    out = os.path.join(d, "out")
    if not os.path.isdir(out): return "not found", 404
    files = [os.path.join(out, f) for f in os.listdir(out) if f.endswith(".report.json")]
    if not files: return "not found", 404
    p = max(files, key=os.path.getmtime)
    return send_file(p, as_attachment=True, download_name=os.path.basename(p), mimetype="application/json")

@app.get("/api/preview/<jid>/<path:name>")
def api_preview(jid, name):
    d, _ = _job(jid)
    if not d: return "not found", 404
    p = os.path.realpath(os.path.join(d, "out", name))
    if not p.startswith(os.path.realpath(d)) or not os.path.isfile(p):
        return "not found", 404
    try:
        from PIL import Image
        im = Image.open(p)
        try:
            im.seek(0)
        except EOFError:
            pass
        im.thumbnail((1600, 1600))
        if im.mode not in ("RGB", "RGBA"):
            im = im.convert("RGBA")
        buf = io.BytesIO()
        im.save(buf, "PNG")
        return Response(buf.getvalue(), mimetype="image/png", headers={"Cache-Control": "no-store"})
    except Exception:
        return "preview tidak tersedia", 404

@app.post("/api/patch")
def api_patch():
    body = request.get_json(force=True) or {}
    d, src = _job(body.get("id", ""))
    if not src: return jsonify(error="Job tidak ditemukan / kedaluwarsa"), 404
    data = bytearray(open(src, "rb").read())
    edits = body.get("edits") or []
    if not isinstance(edits, list) or not edits:
        return jsonify(error="Tidak ada byte yang diubah"), 400
    applied, touched = 0, []
    for e in edits:
        try:
            off = int(e.get("offset"))
            raw = bytes.fromhex("".join(str(e.get("hex", "")).split()))
        except (TypeError, ValueError):
            return jsonify(error="Format edit hex tidak valid"), 400
        if not raw or off < 0 or off + len(raw) > len(data):
            return jsonify(error=f"Offset {off} di luar ukuran file"), 400
        data[off:off + len(raw)] = raw
        applied += len(raw); touched.append(off)
    # simpan salinan asli sekali agar edit manual tetap bisa dibandingkan
    bak = os.path.join(d, ".original")
    os.makedirs(bak, exist_ok=True)
    bpath = os.path.join(bak, os.path.basename(src))
    if not os.path.exists(bpath): shutil.copy2(src, bpath)
    open(src, "wb").write(data)
    a = analyze(src); a["id"] = body.get("id")
    a["patched"] = applied; a["patched_offsets"] = sorted(set(touched))[:64]
    return jsonify(a)

@app.post("/api/chat")
def api_chat():
    body = request.get_json(force=True) or {}
    message = str(body.get("message", "")).strip()
    if not message:
        return jsonify(error="Pertanyaan masih kosong"), 400
    if len(message) > 4000:
        return jsonify(error="Pertanyaan terlalu panjang (maks 4000 karakter)"), 400
    history = body.get("history") or []
    if not isinstance(history, list): history = []
    context = None
    _, src = _job(body.get("id", ""))
    if src:
        try: context = _chat_context(analyze(src))
        except Exception: context = None
    reply, source, suggestions = ai.answer(message, context, history)
    return jsonify(reply=reply, source=source, suggestions=suggestions,
                   has_context=bool(context))

@app.post("/api/carve")
def api_carve():
    d, src = _job(request.get_json(force=True).get("id", ""))
    if not src: return jsonify(error="Job tidak ditemukan"), 404
    shutil.rmtree(os.path.join(d, "carved"), ignore_errors=True)
    res = carve(src, os.path.join(d, "carved"))
    for r in res: r["download"] = f"/api/download/{os.path.basename(d)}/carved/{r['file']}"
    return jsonify(items=res, zip=f"/api/carve_zip/{os.path.basename(d)}")

@app.get("/api/download/<jid>/<path:name>")
def api_download(jid, name):
    d, _ = _job(jid)
    if not d: return "not found", 404
    base = os.path.join(d, "out") if not name.startswith("carved/") else d
    p = os.path.realpath(os.path.join(base, name))
    if not p.startswith(os.path.realpath(d)) or not os.path.isfile(p): return "not found", 404
    return send_file(p, as_attachment=True, download_name=os.path.basename(p))

@app.get("/api/carve_zip/<jid>")
def api_zip(jid):
    d, _ = _job(jid)
    if not d: return "not found", 404
    buf = io.BytesIO(); cd = os.path.join(d, "carved")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for f in os.listdir(cd): z.write(os.path.join(cd, f), f)
    buf.seek(0); return send_file(buf, as_attachment=True, download_name="replex_carved.zip")

@app.get("/api/signatures")
def api_sigs():
    seen, out = set(), []
    for s in sg.SIGS:
        p = sg.public(s)
        if (s["key"], p["magic_hex"]) not in seen: seen.add((s["key"], p["magic_hex"])); out.append(p)
    return jsonify(out)

@app.get("/healthz")
def health():
    return "ok"
