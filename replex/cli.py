"""REPLEX CLI interaktif."""
import argparse, os, sys, time
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text
from . import __version__
from . import signatures as sg
from .repair import repair_file
from .structure import analyze, carve

con = Console()
BANNER = r"""
 ____  _____ ____  _     _______  __
|  _ \| ____|  _ \| |   | ____\ \/ /
| |_) |  _| | |_) | |   |  _|  \  /
|  _ <| |___|  __/| |___| |___ /  \
|_| \_\_____|_|   |_____|_____/_/\_\
"""

def header():
    con.clear()
    con.print(Text(BANNER, style="bold #9d8cff"))
    con.print(f"[dim]forensic file repair  v{__version__}  -  signature - structure - rebuild[/]\n")

def ask_path(label="Path file"):
    p = Prompt.ask(f"[#ffb454]{label}[/]").strip().strip("'\"")
    return os.path.expanduser(p)

def hexline(rows, n=4):
    t = Text()
    for r in rows[:n]:
        t.append(f"{r['off']:08X}  ", style="dim")
        t.append(" ".join(r["hex"]).ljust(48), style="#9d8cff")
        t.append("  " + r["asc"] + "\n", style="white")
    return t

def show_analysis(a, full=True):
    det = a["detected"]
    head = Table.grid(padding=(0, 2))
    head.add_row("File", f"[bold]{a['name']}[/]  ({a['size']:,} byte)")
    head.add_row("Signature", f"[#9d8cff]{a['header_hex']}[/]")
    head.add_row("Tipe terdeteksi", f"[bold green]{det['name']}[/]  [dim]{det['mime']}[/]" if det else "[bold red]tidak dikenali[/]")
    if det: head.add_row("Aturan format", det["desc"])
    head.add_row("Entropi", f"{a['entropy']} / 8  [dim]({a['entropy_hint']})[/]")
    head.add_row("SHA-256", f"[dim]{a['sha256']}[/]")
    head.add_row("Kondisi", "[bold green]SEHAT[/]" if a["health"] == "ok" else "[bold red]RUSAK / ANOMALI[/]")
    con.print(Panel(head, title="[bold]Hasil analisa", border_style="#9d8cff"))
    if full:
        con.print(Panel(hexline(a["hexdump"], 8), title="hexdump 128 byte pertama", border_style="dim"))
        if a["structure"]:
            t = Table(box=box.SIMPLE_HEAD, title="Struktur internal")
            t.add_column("Offset", style="dim"); t.add_column("Field"); t.add_column("Nilai")
            for r in a["structure"][:30]:
                t.add_row(f"0x{r['off']:X}", r["field"], f"[red]{r['value']}[/]" if r["bad"] else r["value"])
            con.print(t)
        if a["embedded"]:
            t = Table(box=box.SIMPLE_HEAD, title="Signature lain di dalam file")
            t.add_column("Offset", style="dim"); t.add_column("Tipe")
            for e in a["embedded"][:10]: t.add_row(f"0x{e['off']:X}", e["name"])
            con.print(t)
    for i in a["issues"]:
        con.print(f"  [bold #ffb454]![/] {i}")

def do_analyze(path):
    with con.status("[#9d8cff]membaca signature & struktur..."):
        a = analyze(path)
    show_analysis(a); return a

def do_repair(path, out_dir, force=None, ask=True):
    a = do_analyze(path)
    if ask and a["health"] == "ok" and not Confirm.ask("\nFile terlihat sehat. Tetap proses?", default=False):
        return None
    with con.status("[#9d8cff]memperbaiki..."):
        time.sleep(0.3); r = repair_file(path, out_dir, force)
    if not r["ok"]:
        con.print(Panel(f"[bold red]{r['error']}[/]\n" + "\n".join(f"- {n}" for n in r["notes"]), title="Gagal", border_style="red"))
        if ask and Confirm.ask("Coba carve (ekstrak file tertanam) dari file ini?", default=True): do_carve(path, out_dir)
        return r
    body = "\n".join(f"[green]+[/] {n}" for n in r["notes"])
    status = "[bold green]PULIH - struktur valid[/]" if r.get("fixed") else "[bold #ffb454]PARSIAL - cek manual hasilnya[/]"
    rep = r.get("report") or {}
    conf = rep.get("confidence", "-")
    changed = (rep.get("diff") or {}).get("changed_bytes", "-")
    con.print(Panel(f"{status}\nKeyakinan: [bold]{conf}[/]  -  byte berubah: [bold]{changed}[/]\n\n{body}\n\n[bold]Output:[/] {r['output']}", title="Hasil repair", border_style="green"))
    if r.get("after") and r["after"]["issues"]:
        for i in r["after"]["issues"]: con.print(f"  [#ffb454]sisa:[/] {i}")
    return r

def do_carve(path, out_dir):
    with con.status("[#9d8cff]memindai signature di seluruh byte..."):
        res = carve(path, os.path.join(out_dir, "carved"))
    if not res: con.print("[red]Tidak ada file tertanam ditemukan.[/]"); return
    t = Table(title="File hasil carving", box=box.SIMPLE_HEAD)
    for c in ("File", "Offset", "Ukuran", "Tipe"): t.add_column(c)
    for r in res: t.add_row(r["file"], f"0x{r['offset']:X}", f"{r['size']:,}", r["type"])
    con.print(t); con.print(f"Disimpan di [bold]{os.path.join(out_dir, 'carved')}[/]")

def do_batch(folder, out_dir):
    files = [os.path.join(folder, f) for f in sorted(os.listdir(folder)) if os.path.isfile(os.path.join(folder, f))]
    t = Table(title=f"Batch repair: {len(files)} file", box=box.SIMPLE_HEAD)
    for c in ("File", "Status", "Catatan"): t.add_column(c)
    for f in files:
        r = repair_file(f, out_dir)
        st = "[green]pulih[/]" if r.get("fixed") else ("[#ffb454]parsial[/]" if r["ok"] else "[red]gagal[/]")
        t.add_row(os.path.basename(f), st, (r.get("error") or "; ".join(r["notes"]))[:70])
    con.print(t)

def do_signatures():
    t = Table(title="Kamus signature", box=box.SIMPLE_HEAD)
    for c in ("Tipe", "Ekstensi", "Offset", "Magic bytes", "Struktur"): t.add_column(c)
    seen = set()
    for s in sg.SIGS:
        p = sg.public(s)
        if (s["key"], p["magic_hex"]) in seen: continue
        seen.add((s["key"], p["magic_hex"]))
        t.add_row(s["name"], ",".join(s["exts"][:3]), str(p["magic_offset"]), f"[#9d8cff]{p['magic_hex']}[/]", s["desc"])
    con.print(t)

def run_web(port=8080):
    from .web import app
    con.print(f"[bold #9d8cff]Web GUI aktif di http://localhost:{port}[/]  (Ctrl+C untuk berhenti)")
    app.run(host="0.0.0.0", port=port)

def menu():
    out_dir = os.path.abspath("replex_output")
    while True:
        header()
        t = Table.grid(padding=(0, 2))
        for k, v in [("1", "Repair file"), ("2", "Analisa signature & struktur (belajar dulu)"), ("3", "Carve - ekstrak file tertanam"),
                     ("4", "Batch repair satu folder"), ("5", "Kamus signature"), ("6", "Jalankan Web GUI"), ("0", "Keluar")]:
            t.add_row(f"[bold #ffb454]{k}[/]", v)
        con.print(Panel(t, title="Menu", border_style="#9d8cff", width=60))
        con.print(f"[dim]Output: {out_dir}[/]")
        c = Prompt.ask("Pilih", choices=list("0123456"), default="1")
        try:
            if c == "0": con.print("Sampai jumpa."); return
            if c == "6": run_web(); continue
            if c == "5": do_signatures()
            elif c in "1234":
                p = ask_path("Path folder" if c == "4" else "Path file")
                if not os.path.exists(p): con.print("[red]Path tidak ditemukan.[/]")
                elif c == "1":
                    force = None
                    if Confirm.ask("Paksa tipe file manual? (jika tipe tidak terdeteksi)", default=False):
                        force = Prompt.ask("Tipe", choices=sorted({s["key"] for s in sg.SIGS}))
                    do_repair(p, out_dir, force)
                elif c == "2": do_analyze(p)
                elif c == "3": do_carve(p, out_dir)
                elif c == "4": do_batch(p, out_dir)
        except KeyboardInterrupt:
            pass
        except Exception as e:
            con.print(f"[bold red]Error:[/] {e}")
        Prompt.ask("\n[dim]Enter untuk kembali ke menu[/]", default="")

def main():
    ap = argparse.ArgumentParser(prog="replex", description="Replex - forensic file repair")
    sub = ap.add_subparsers(dest="cmd")
    for n in ("analyze", "repair", "carve"):
        p = sub.add_parser(n); p.add_argument("file"); p.add_argument("-o", "--out", default="replex_output")
        if n == "repair": p.add_argument("--force", help="paksa tipe (png, jpg, pdf, zip, ...)")
    p = sub.add_parser("batch"); p.add_argument("folder"); p.add_argument("-o", "--out", default="replex_output")
    w = sub.add_parser("web"); w.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8080)))
    sub.add_parser("sigs")
    a = ap.parse_args()
    try:
        if not a.cmd: menu()
        elif a.cmd == "analyze": do_analyze(a.file)
        elif a.cmd == "repair": do_repair(a.file, a.out, a.force, ask=False)
        elif a.cmd == "carve": do_carve(a.file, a.out)
        elif a.cmd == "batch": do_batch(a.folder, a.out)
        elif a.cmd == "sigs": do_signatures()
        elif a.cmd == "web": run_web(a.port)
    except KeyboardInterrupt:
        sys.exit(130)

if __name__ == "__main__":
    main()
