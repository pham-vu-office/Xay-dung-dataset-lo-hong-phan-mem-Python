#!/usr/bin/env python3
"""
Bước 1 của pipeline: thu thập lỗ hổng các thư viện Python (PyPI) từ OSV.dev.

Nguồn: bản dump toàn bộ ecosystem PyPI của OSV
    https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
OSV gộp dữ liệu từ PyPA Advisory Database (PYSEC-*) và GitHub Advisory
Database (GHSA-*). Một lỗ hổng thường có cả hai bản ghi cùng trỏ về một CVE,
nên script gộp chúng lại thành một dòng.

Kết quả (mặc định trong data/):
    osv_pypi.jsonl   mỗi dòng một lỗ hổng, giữ nguyên dạng list
    osv_pypi.csv     cùng nội dung, list được nối bằng " | "

Ví dụ:
    python crawler/collect.py                         # toàn bộ
    python crawler/collect.py --since 2020 --require-fix
    python crawler/collect.py --limit 100             # chạy thử nhanh
    python crawler/collect.py --refresh               # tải lại dump mới nhất

Cần: Python >= 3.9, thư viện `cvss` (pip install -r crawler/requirements.txt).
"""
import argparse
import csv
import json
import os
import re
import sys
import urllib.request
import zipfile
from collections import defaultdict

try:
    from cvss import CVSS3, CVSS4
except ImportError:  # vẫn chạy được, chỉ thiếu điểm số
    CVSS3 = CVSS4 = None

OSV_PYPI_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_ZIP = os.path.join(ROOT, "data", "raw", "osv_pypi_all.zip")
DEFAULT_OUT = os.path.join(ROOT, "data")

# Tiền tố ID được giữ lại. MAL-* là package độc hại (malware), không phải lỗ hổng.
KEEP_PREFIXES = ("PYSEC-", "GHSA-", "OSV-")
ID_RE = re.compile(r"^(CVE|GHSA|PYSEC|OSV)-")
COMMIT_RE = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})", re.I)
PR_RE = re.compile(r"https?://github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)", re.I)

CSV_COLUMNS = [
    "ID", "osv_ids", "package", "title", "description", "score", "severity",
    "cvss_vector", "cwe", "affected_ranges", "fixed_versions", "published",
    "modified", "repo", "fix_commits", "fix_prs",
]


# --------------------------------------------------------------------------- #
# Tải và đọc dữ liệu
# --------------------------------------------------------------------------- #
def download(path, refresh=False):
    if os.path.isfile(path) and not refresh:
        print(f"[i] Dùng bản dump đã có: {path}")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    print(f"[i] Đang tải {OSV_PYPI_ZIP} ...")
    tmp = path + ".part"
    req = urllib.request.Request(OSV_PYPI_ZIP, headers={"User-Agent": "python-vuln-dataset-crawler"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    os.replace(tmp, path)
    print(f"[i] Đã lưu {os.path.getsize(path) / 1e6:.1f} MB")


def load_records(zip_path):
    recs = []
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith(".json") or not name.startswith(KEEP_PREFIXES):
                continue
            rec = json.loads(z.read(name))
            if rec.get("withdrawn"):
                continue
            recs.append(rec)
    return recs


# --------------------------------------------------------------------------- #
# Gộp các bản ghi cùng mô tả một lỗ hổng (union-find trên id + aliases)
# --------------------------------------------------------------------------- #
class DSU:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        self.p[self.find(a)] = self.find(b)


def group_records(recs):
    dsu = DSU()
    for r in recs:
        dsu.find(r["id"])
        for a in r.get("aliases", []):
            if ID_RE.match(a):
                dsu.union(r["id"], a)
    groups = defaultdict(list)
    for r in recs:
        groups[dsu.find(r["id"])].append(r)
    return list(groups.values())


# --------------------------------------------------------------------------- #
# Trích xuất từng trường
# --------------------------------------------------------------------------- #
def severity_label(score):
    if score is None:
        return ""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def cvss_score(vector, kind):
    try:
        if kind == "CVSS_V3" and CVSS3:
            return float(CVSS3(vector).base_score)
        if kind == "CVSS_V4" and CVSS4:
            return float(CVSS4(vector).base_score)
    except Exception:
        pass
    return None


def pick_severity(group):
    """Ưu tiên CVSS v3 (phổ biến, so sánh được với NVD), rồi đến v4,
    cuối cùng là nhãn chữ của GitHub nếu không có vector."""
    ordered = sorted(group, key=lambda r: not r["id"].startswith("GHSA"))
    for kind in ("CVSS_V3", "CVSS_V4"):
        for r in ordered:
            for s in r.get("severity", []):
                if s.get("type") == kind:
                    score = cvss_score(s["score"], kind)
                    return score, severity_label(score) if score is not None else "", s["score"]
    for r in ordered:
        label = (r.get("database_specific") or {}).get("severity", "")
        if label:
            return None, label.lower().replace("moderate", "medium"), ""
    return None, "", ""


def canonical_id(ids):
    for prefix in ("CVE-", "GHSA-", "PYSEC-", "OSV-"):
        cands = sorted(i for i in ids if i.startswith(prefix))
        if cands:
            return cands[0]
    return sorted(ids)[0]


def ranges_for(affected):
    """'0 -> 2.3.1' cho từng khoảng ECOSYSTEM của một package."""
    out, fixed = [], []
    for rg in affected.get("ranges", []):
        if rg.get("type") != "ECOSYSTEM":
            continue
        intro = None
        for ev in rg.get("events", []):
            if "introduced" in ev:
                intro = ev["introduced"]
            elif "fixed" in ev or "last_affected" in ev:
                end = ev.get("fixed") or f"<={ev['last_affected']}"
                out.append(f"{intro or '0'} -> {end}")
                if "fixed" in ev:
                    fixed.append(ev["fixed"])
                intro = None
        if intro is not None:
            out.append(f"{intro} -> *")
    return out, fixed


def collect_fixes(group):
    commits, prs, repos = {}, set(), set()

    def add_commit(owner, repo, sha):
        key = (owner.lower(), repo.lower().removesuffix(".git"))
        repos.add(f"https://github.com/{key[0]}/{key[1]}")
        sha = sha.lower()
        for existing in list(commits):
            ek, es = existing
            if ek == key and (es.startswith(sha) or sha.startswith(es)):
                if len(sha) > len(es):  # giữ SHA đầy đủ hơn
                    del commits[existing]
                    break
                return
        commits[(key, sha)] = f"https://github.com/{key[0]}/{key[1]}/commit/{sha}"

    for r in group:
        for ref in r.get("references", []):
            url = ref.get("url", "")
            if m := COMMIT_RE.match(url):
                add_commit(*m.groups())
            elif m := PR_RE.match(url):
                prs.add(f"https://github.com/{m[1].lower()}/{m[2].lower()}/pull/{m[3]}")
        for aff in r.get("affected", []):
            for rg in aff.get("ranges", []):
                if rg.get("type") != "GIT":
                    continue
                m = re.match(r"https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", rg.get("repo", ""))
                if not m:
                    continue
                for ev in rg.get("events", []):
                    if re.fullmatch(r"[0-9a-f]{7,40}", ev.get("fixed", "")):
                        add_commit(m[1], m[2], ev["fixed"])
    return sorted(commits.values()), sorted(prs), sorted(repos)


def merge_group(group):
    ids = set()
    for r in group:
        ids.add(r["id"])
        ids.update(a for a in r.get("aliases", []) if ID_RE.match(a))
    ghsa = [r for r in group if r["id"].startswith("GHSA")]
    best = (ghsa or group)[0]  # GHSA có tiêu đề và mô tả đầy đủ hơn

    packages, ranges, fixed = [], [], []
    for r in group:
        for aff in r.get("affected", []):
            pkg = aff.get("package", {})
            if pkg.get("ecosystem") != "PyPI":
                continue
            name = pkg.get("name", "").lower()
            if name and name not in packages:
                packages.append(name)
            rg, fx = ranges_for(aff)
            ranges += [f"{name}: {x}" for x in rg if f"{name}: {x}" not in ranges]
            fixed += [f"{name}=={x}" for x in fx if f"{name}=={x}" not in fixed]
    if not packages:
        return None

    cwes = sorted({c for r in group for c in (r.get("database_specific") or {}).get("cwe_ids", [])})
    score, sev, vector = pick_severity(group)
    commits, prs, repos = collect_fixes(group)
    details = (best.get("details") or "").strip()
    title = (best.get("summary") or "").strip() or details.split(". ")[0][:200]

    return {
        "ID": canonical_id(ids),
        "osv_ids": sorted(ids),
        "package": packages,
        "title": title,
        "description": details,
        "score": score,
        "severity": sev,
        "cvss_vector": vector,
        "cwe": cwes,
        "affected_ranges": ranges,
        "fixed_versions": fixed,
        "published": min((r.get("published", "") for r in group if r.get("published")), default="")[:10],
        "modified": max((r.get("modified", "") for r in group), default="")[:10],
        "repo": repos,
        "fix_commits": commits,
        "fix_prs": prs,
    }


# --------------------------------------------------------------------------- #
# Ghi kết quả
# --------------------------------------------------------------------------- #
def write_outputs(rows, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    jsonl = os.path.join(out_dir, "osv_pypi.jsonl")
    csv_path = os.path.join(out_dir, "osv_pypi.csv")
    with open(jsonl, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:  # utf-8-sig để Excel đọc đúng tiếng Việt/ký tự lạ
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for row in rows:
            w.writerow({k: " | ".join(v) if isinstance(v, list) else ("" if v is None else v) for k, v in row.items()})
    return jsonl, csv_path


def summarize(rows):
    n = len(rows)
    if not n:
        return
    pct = lambda k: f"{k} ({k / n:.0%})"
    print(f"\n[✓] {n} lỗ hổng sau khi gộp")
    print(f"    có CVE ID          : {pct(sum(r['ID'].startswith('CVE-') for r in rows))}")
    print(f"    có điểm CVSS       : {pct(sum(r['score'] is not None for r in rows))}")
    print(f"    có CWE             : {pct(sum(bool(r['cwe']) for r in rows))}")
    print(f"    có commit vá GitHub: {pct(sum(bool(r['fix_commits']) for r in rows))}")
    print(f"    có PR vá GitHub    : {pct(sum(bool(r['fix_prs']) for r in rows))}")
    print(f"    số package khác nhau: {len({p for r in rows for p in r['package']})}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--zip", default=DEFAULT_ZIP, help="nơi lưu/đọc bản dump OSV")
    ap.add_argument("--out-dir", default=DEFAULT_OUT, help="thư mục ghi osv_pypi.csv/.jsonl")
    ap.add_argument("--refresh", action="store_true", help="tải lại bản dump mới nhất")
    ap.add_argument("--since", type=int, help="chỉ giữ lỗ hổng công bố từ năm này trở đi")
    ap.add_argument("--cve-only", action="store_true", help="chỉ giữ lỗ hổng có CVE ID")
    ap.add_argument("--require-fix", action="store_true", help="chỉ giữ lỗ hổng có link commit vá trên GitHub")
    ap.add_argument("--limit", type=int, help="chỉ ghi N dòng đầu (để chạy thử)")
    args = ap.parse_args()

    if CVSS3 is None:
        print("[!] Chưa cài thư viện `cvss`, cột score sẽ trống. Chạy: pip install -r crawler/requirements.txt")

    download(args.zip, args.refresh)
    recs = load_records(args.zip)
    print(f"[i] Đọc {len(recs)} bản ghi PYSEC/GHSA còn hiệu lực")

    rows = [m for g in group_records(recs) if (m := merge_group(g))]
    if args.since:
        rows = [r for r in rows if r["published"][:4].isdigit() and int(r["published"][:4]) >= args.since]
    if args.cve_only:
        rows = [r for r in rows if r["ID"].startswith("CVE-")]
    if args.require_fix:
        rows = [r for r in rows if r["fix_commits"]]
    rows.sort(key=lambda r: (r["published"], r["ID"]), reverse=True)
    if args.limit:
        rows = rows[: args.limit]

    summarize(rows)
    jsonl, csv_path = write_outputs(rows, args.out_dir)
    print(f"\n[✓] Đã ghi:\n    {csv_path}\n    {jsonl}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # để in tiếng Việt trên terminal Windows
    main()
