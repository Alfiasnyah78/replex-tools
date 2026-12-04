"""Repair report: confidence, before/after diff, ringkasan bukti."""
import hashlib
import time


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def byte_diff(a, b, max_ranges=120, max_bytes=32):
    """Bandingkan dua buffer byte dan kembalikan ringkasan perbedaan.

    Karena hasil repair bisa berubah ukuran, diff dilakukan pada bagian yang
    beririsan (common length) lalu sisa panjang dicatat sebagai tambahan /
    pemotongan di akhir. Range yang berdekatan digabung agar mudah dibaca.
    """
    n = min(len(a), len(b))
    ranges = []
    changed = 0
    cur = None
    for i in range(n):
        if a[i] != b[i]:
            changed += 1
            if cur is None:
                cur = [i, i + 1]
            elif i == cur[1]:
                cur[1] = i + 1
            else:
                ranges.append(cur)
                cur = [i, i + 1]
    if cur:
        ranges.append(cur)

    delta = len(b) - len(a)
    total = changed + abs(delta)
    out = []
    for start, end in ranges[:max_ranges]:
        out.append({
            "offset": start,
            "length": end - start,
            "before_hex": a[start:min(end, start + max_bytes)].hex(" ").upper(),
            "after_hex": b[start:min(end, start + max_bytes)].hex(" ").upper(),
            "truncated": end - start > max_bytes,
        })
    return {
        "changed_bytes": total,
        "changed_in_common": changed,
        "length_before": len(a),
        "length_after": len(b),
        "length_delta": delta,
        "ranges": out,
        "ranges_truncated": len(ranges) > max_ranges,
        "range_count": len(ranges),
    }


def confidence(before, after, notes=None):
    """Tingkat keyakinan hasil repair: tinggi / sedang / parsial."""
    if not after:
        return "tidak diketahui"
    issues_before = before.get("issues") or []
    issues_after = after.get("issues") or []
    if after.get("health") == "ok":
        return "tinggi"
    resolved = max(0, len(issues_before) - len(issues_after))
    if resolved and len(issues_after) <= max(1, len(issues_before) // 2):
        return "sedang"
    if resolved:
        return "sedang"
    return "parsial"


def build(before, after, original, repaired, engine, notes, partial=False):
    """Bangun objek laporan lengkap untuk satu sesi repair."""
    diff = byte_diff(original, repaired) if repaired is not None else None
    conf = "parsial" if partial else confidence(before, after, notes)
    issues_before = list(before.get("issues") or [])
    issues_after = list((after or {}).get("issues") or [])
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "file": before.get("name"),
        "engine": engine,
        "confidence": conf,
        "partial": bool(partial),
        "size": {
            "before": len(original) if original is not None else before.get("size"),
            "after": len(repaired) if repaired is not None else None,
            "delta": (len(repaired) - len(original)) if (repaired is not None and original is not None) else None,
        },
        "hash": {
            "before": sha256_bytes(original) if original is not None else before.get("sha256"),
            "after": sha256_bytes(repaired) if repaired is not None else None,
        },
        "health": {
            "before": before.get("health"),
            "after": (after or {}).get("health"),
        },
        "issues_before": issues_before,
        "issues_after": issues_after,
        "resolved_count": max(0, len(issues_before) - len(issues_after)),
        "steps": list(notes or []),
        "diff": diff,
    }
