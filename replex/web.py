"""Web GUI Replex (Flask)."""
import io, os, shutil, time, uuid, zipfile
from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename
from . import signatures as sg
from .repair import repair_file
from .structure import analyze, carve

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
    jid = secure_filename(jid); d = os.path.join(DATA, jid)
    if not os.path.isdir(d): return None, None
    src = next((f for f in os.listdir(d) if os.path.isfile(os.path.join(d, f))), None)
    return d, os.path.join(d, src) if src else None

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
    if r.get("output"): r["download"] = f"/api/download/{os.path.basename(d)}/{os.path.basename(r['output'])}"; r["output_name"] = os.path.basename(r["output"])
    r.pop("output", None)
    for k in ("before", "after"):
        if r.get(k): r[k] = {x: r[k][x] for x in ("health", "issues", "size", "sha256", "header_hex", "hexdump", "structure")}
    return jsonify(r)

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
