#!/usr/bin/env python3
"""
Bước 2 của pipeline: lấy code của từng hàm TRƯỚC và SAU khi vá lỗi.

Đầu vào : data/osv_pypi.jsonl (kết quả của crawler/collect.py)
Đầu ra  : data/functions.jsonl và data/functions.csv
          mỗi dòng là một hàm bị commit vá lỗi sửa đổi:
          code_before = phiên bản có lỗ hổng, code_after = phiên bản đã vá.

Cách làm (không dùng GitHub API nên không cần token, không bị giới hạn 60 request/giờ):
  1. Với mỗi commit vá, tải https://github.com/<owner>/<repo>/commit/<sha>.diff
     (dùng .diff chứ không dùng .patch: với merge commit, .patch là chuỗi nhiều patch con
     sửa cùng một file, không áp ngược được; .diff là một diff gộp duy nhất)
  2. Với mỗi file .py bị sửa (bỏ qua test, docs, ví dụ), tải nội dung file SAU khi vá
     từ raw.githubusercontent.com, rồi dựng lại file TRƯỚC khi vá bằng cách áp ngược patch.
  3. Phân tích cả hai phiên bản bằng `ast`, tìm các hàm/method có dòng bị sửa,
     ghép cặp theo tên đầy đủ (vd. `Session.load`).

Code tải về chỉ được phân tích cú pháp bằng ast.parse, không bao giờ được chạy.
Kết quả tải về được lưu đệm trong data/raw/github/, chạy lại sẽ không tải lại.

Ví dụ:
    python crawler/extract_functions.py --limit 50          # chạy thử 50 lỗ hổng
    python crawler/extract_functions.py                     # toàn bộ
    python crawler/extract_functions.py --since 2020 --workers 8
"""
import argparse
import ast
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_IN = os.path.join(ROOT, "data", "osv_pypi.jsonl")
DEFAULT_OUT = os.path.join(ROOT, "data")
CACHE = os.path.join(ROOT, "data", "raw", "github")
UA = {"User-Agent": "python-vuln-dataset-crawler"}

COMMIT_RE = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# File không phải code thư viện: test, tài liệu, ví dụ, benchmark, script build
SKIP_PATH_RE = re.compile(
    r"(^|/)(tests?|testing|docs?|examples?|benchmarks?|scripts?)/|(^|/)(test_[^/]*|[^/]*_test|conftest|setup)\.py$",
    re.I,
)
MAX_FUNC_LINES = 400  # hàm quá dài thường là code sinh tự động, ít giá trị khi học

CSV_COLUMNS = [
    "ID", "package", "cwe", "score", "severity", "repo", "commit", "file", "function", "change", "lines_before", "lines_after", "code_before", "code_after",
]


# --------------------------------------------------------------------------- #
# Tải có lưu đệm và thử lại
# --------------------------------------------------------------------------- #
def safe_rel(path):
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return os.path.join(*parts) if parts else "_"


def fetch(url, cache_path, retries=4):
    """Trả về text, hoặc None nếu 404/không tải được. Lưu đệm cả kết quả 404."""
    miss = cache_path + ".404"
    if os.path.isfile(cache_path):
        with open(cache_path, encoding="utf-8", errors="replace") as f:
            return f.read()
    if os.path.isfile(miss):
        return None
    delay = 5
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                data = r.read().decode("utf-8", errors="replace")
            os.makedirs(os.path.dirname(cache_path), exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as f:
                f.write(data)
            return data
        except urllib.error.HTTPError as e:
            if e.code in (404, 410, 451):
                os.makedirs(os.path.dirname(miss), exist_ok=True)
                open(miss, "w").close()
                return None
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                wait = int(e.headers.get("Retry-After") or delay)
                time.sleep(wait)
                delay *= 2
                continue
            return None
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt < retries - 1:
                time.sleep(delay)
                delay *= 2
                continue
            return None
    return None


# --------------------------------------------------------------------------- #
# Đọc patch dạng unified diff
# --------------------------------------------------------------------------- #
@dataclass
class FilePatch:
    old_path: str
    new_path: str
    status: str = "modified"  # modified | added | deleted | renamed | binary
    hunks: list = field(default_factory=list)  # [(old_start, new_start, [(tag, text), ...])]


def parse_diff(text):
    """Trả về [FilePatch]. Dùng số dòng trong header @@ để biết hunk kết thúc ở đâu."""
    lines = text.split("\n")
    files, cur, i = [], None, 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("diff --git "):
            m = re.match(r"diff --git a/(.+) b/(.+)$", ln)
            cur = FilePatch(m[1], m[2]) if m else None
            if cur:
                files.append(cur)
            i += 1
            continue
        if cur is None:
            i += 1
            continue
        if ln.startswith("new file mode"):
            cur.status = "added"
        elif ln.startswith("deleted file mode"):
            cur.status = "deleted"
        elif ln.startswith("rename from"):
            cur.status = "renamed"
        elif ln.startswith("Binary files") or ln.startswith("GIT binary patch"):
            cur.status = "binary"
        elif m := HUNK_RE.match(ln):
            old_start, old_len = int(m[1]), int(m[2] or 1)
            new_start, new_len = int(m[3]), int(m[4] or 1)
            body, i = [], i + 1
            while (old_len > 0 or new_len > 0) and i < len(lines):
                t = lines[i]
                if t.startswith("\\"):  # "\ No newline at end of file"
                    i += 1
                    continue
                tag, txt = (t[:1] or " "), t[1:]
                if tag == " ":
                    old_len -= 1
                    new_len -= 1
                elif tag == "-":
                    old_len -= 1
                elif tag == "+":
                    new_len -= 1
                else:
                    break
                body.append((tag, txt))
                i += 1
            cur.hunks.append((old_start, new_start, body))
            continue
        i += 1
    return files


def reverse_apply(new_text, fp):
    """Dựng lại file cũ từ file mới + patch.
    Trả về (old_text, old_changed_lines, new_changed_lines) hoặc None nếu patch không khớp."""
    new_lines = new_text.split("\n")
    old, old_changed, new_changed = [], set(), set()
    pos = 0  # chỉ số (0-based) dòng tiếp theo của file mới chưa xử lý
    for old_start, new_start, body in fp.hunks:
        start = max(new_start - 1, 0) if any(t != "-" for t, _ in body) else new_start
        if start < pos or start > len(new_lines):
            return None
        old.extend(new_lines[pos:start])
        pos = start
        for tag, txt in body:
            if tag == " ":
                if pos >= len(new_lines) or new_lines[pos].rstrip("\r") != txt.rstrip("\r"):
                    return None
                old.append(new_lines[pos])
                pos += 1
            elif tag == "-":
                old.append(txt)
                old_changed.add(len(old))  # số dòng 1-based trong file cũ
                if pos > 0:
                    new_changed.add(pos)  # dòng mới ngay trước chỗ bị xoá
            else:  # "+"
                if pos >= len(new_lines) or new_lines[pos].rstrip("\r") != txt.rstrip("\r"):
                    return None
                new_changed.add(pos + 1)
                if old:
                    old_changed.add(len(old))  # dòng cũ ngay trước chỗ được thêm
                pos += 1
    old.extend(new_lines[pos:])
    return "\n".join(old), old_changed, new_changed


# --------------------------------------------------------------------------- #
# Tìm hàm bằng ast
# --------------------------------------------------------------------------- #
def functions_in(source):
    """{qualname: (start, end)} cho hàm/method, không tách hàm lồng bên trong hàm.
    Đi vào cả khối if/try/with ở cấp module và class (vd. hàm định nghĩa trong try/except)."""
    try:
        with warnings.catch_warnings():  # code của người khác hay có "\d" trong chuỗi thường
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    out = {}

    def visit(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([d.lineno for d in child.decorator_list] + [child.lineno])
                name = prefix + child.name
                if name in out:  # định nghĩa lại (vd. trong nhánh try/except): giữ cả hai
                    name = f"{name}@{start}"
                out[name] = (start, child.end_lineno)
            elif isinstance(child, ast.ClassDef):
                visit(child, f"{prefix}{child.name}.")
            elif isinstance(child, ast.stmt):
                visit(child, prefix)

    visit(tree, "")
    return out


def touched(funcs, changed):
    return {n for n, (s, e) in funcs.items() if any(s <= ln <= e for ln in changed)}


def slice_lines(text, span):
    s, e = span
    return "\n".join(text.split("\n")[s - 1 : e])


def normalized(code):
    return [ln.strip() for ln in code.split("\n") if ln.strip() and not ln.strip().startswith("#")]


# --------------------------------------------------------------------------- #
# Xử lý một commit
# --------------------------------------------------------------------------- #
def process_commit(vuln, owner, repo, sha, stats):
    base = os.path.join(CACHE, f"{owner}__{repo}".lower(), sha)
    diff = fetch(f"https://github.com/{owner}/{repo}/commit/{sha}.diff", os.path.join(base, "commit.diff"))
    if diff is None:
        stats["commit_not_found"] += 1
        return []
    files = parse_diff(diff)
    rows = []
    for fp in files:
        if not fp.new_path.endswith(".py") or fp.status in ("binary", "deleted"):
            continue
        if SKIP_PATH_RE.search(fp.new_path):
            stats["file_skipped_test_docs"] += 1
            continue
        new_text = fetch(
            f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{fp.new_path}",
            os.path.join(base, "files", safe_rel(fp.new_path)),
        )
        if new_text is None:
            stats["file_not_found"] += 1
            continue
        if fp.status == "added":
            old_text, old_ch, new_ch = "", set(), set(range(1, new_text.count("\n") + 2))
        else:
            res = reverse_apply(new_text, fp)
            if res is None:
                stats["patch_mismatch"] += 1
                continue
            old_text, old_ch, new_ch = res
        f_old = functions_in(old_text) if old_text else {}
        f_new = functions_in(new_text)
        if f_old is None or f_new is None:
            stats["file_parse_error"] += 1  # thường là code Python 2
            continue
        stats["files_ok"] += 1
        for name in sorted(touched(f_old, old_ch) | touched(f_new, new_ch)):
            before = slice_lines(old_text, f_old[name]) if name in f_old else ""
            after = slice_lines(new_text, f_new[name]) if name in f_new else ""
            if normalized(before) == normalized(after):
                continue  # chỉ đổi khoảng trắng/comment
            nb, na = (before.count("\n") + 1 if before else 0), (after.count("\n") + 1 if after else 0)
            if max(nb, na) > MAX_FUNC_LINES:
                stats["func_too_long"] += 1
                continue
            rows.append({
                "ID": vuln["ID"],
                "package": vuln["package"],
                "cwe": vuln["cwe"],
                "score": vuln["score"],
                "severity": vuln["severity"],
                "repo": f"https://github.com/{owner}/{repo}",
                "commit": sha,
                "file": fp.new_path,
                "function": name,
                "change": "modified" if before and after else ("added" if after else "removed"),
                "lines_before": nb,
                "lines_after": na,
                "code_before": before,
                "code_after": after,
            })
    return rows


def process_vuln(vuln, max_commits, stats):
    rows = []
    for url in vuln["fix_commits"][:max_commits]:
        if m := COMMIT_RE.match(url):
            rows += process_commit(vuln, m[1], m[2], m[3], stats)
    return rows


# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default=DEFAULT_IN)
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--since", type=int, help="chỉ xử lý lỗ hổng công bố từ năm này")
    ap.add_argument("--limit", type=int, help="chỉ xử lý N lỗ hổng đầu tiên (để chạy thử)")
    ap.add_argument("--max-commits", type=int, default=5, help="số commit vá tối đa cho mỗi lỗ hổng")
    ap.add_argument("--workers", type=int, default=6, help="số luồng tải song song")
    args = ap.parse_args()

    with open(args.input, encoding="utf-8") as f:
        vulns = [json.loads(l) for l in f if l.strip()]
    vulns = [v for v in vulns if v["fix_commits"]]
    if args.since:
        vulns = [v for v in vulns if v["published"][:4].isdigit() and int(v["published"][:4]) >= args.since]
    if args.limit:
        vulns = vulns[: args.limit]
    print(f"[i] {len(vulns)} lỗ hổng có commit vá cần xử lý, {args.workers} luồng")

    from collections import Counter
    stats, results, done = Counter(), {}, 0
    t0 = time.time()
    with ThreadPoolExecutor(args.workers) as pool:
        futs = {pool.submit(process_vuln, v, args.max_commits, stats): v["ID"] for v in vulns}
        for fut in as_completed(futs):
            try:
                results[futs[fut]] = fut.result()
            except Exception as e:  # một lỗ hổng lỗi không làm hỏng cả lần chạy
                stats["error"] += 1
                print(f"[!] {futs[fut]}: {e!r}")
            done += 1
            if done % 100 == 0 or done == len(vulns):
                n_rows = sum(len(r) for r in results.values())
                print(f"    {done}/{len(vulns)} lỗ hổng · {n_rows} hàm · {time.time() - t0:.0f}s", flush=True)

    rows = [r for v in vulns for r in results.get(v["ID"], [])]  # giữ thứ tự ổn định
    os.makedirs(args.out_dir, exist_ok=True)
    jsonl = os.path.join(args.out_dir, "functions.jsonl")
    csv_path = os.path.join(args.out_dir, "functions.csv")
    with open(jsonl, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: " | ".join(v) if isinstance(v, list) else ("" if v is None else v) for k, v in r.items()})

    covered = sum(1 for v in vulns if results.get(v["ID"]))
    print(f"\n[✓] {len(rows)} cặp hàm trước/sau khi vá, từ {covered}/{len(vulns)} lỗ hổng "
          f"({covered / max(1, len(vulns)):.0%})")
    print("    " + " · ".join(f"{k}={v}" for k, v in sorted(stats.items())))
    print(f"[✓] Đã ghi:\n    {csv_path}\n    {jsonl}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
