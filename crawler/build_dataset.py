#!/usr/bin/env python3
"""
Bước 3 của pipeline: làm sạch cặp hàm trước/sau khi vá và chia train/valid/test.

Đầu vào : data/functions.jsonl (kết quả của crawler/extract_functions.py)
Đầu ra  : data/dataset/
    train.jsonl.gz, valid.jsonl.gz, test.jsonl.gz   cặp hàm đã làm sạch (có code)
    index.csv                                       mọi cặp, không có code, kèm cột split
    cleaning_report.json                            số dòng bị loại ở từng bước

Các luật làm sạch (theo thứ tự):
  1. Chỉ giữ hàm `modified` (có cả bản trước và sau khi vá). Hàm `added`/`removed`
     không có cặp đối chiếu nên không dùng để học "có lỗ hổng" vs "đã vá".
  2. Bỏ commit sửa quá nhiều hàm (mặc định > 20, tức 5% commit lớn nhất). Các commit này
     thường là refactor hoặc đổi phiên bản kèm bản vá, phần lớn hàm không liên quan lỗ hổng.
  3. Bỏ file không phải code viết tay: migrations, third_party/vendor, code sinh tự động.
  4. Bỏ code test (tests.py, thư mục testsuite, e2e, lớp TestCase...): đây không phải code có lỗ hổng.
  5. Bỏ hàm quá ngắn (code trước khi vá <= 2 dòng).
  6. Bỏ cặp chỉ khác khoảng trắng.
  7. Bỏ cặp trùng: cùng code trước khi vá (một bản vá dùng cho nhiều CVE/package).
     Giữ một dòng và ghi mọi ID liên quan vào cột `all_ids`.
  8. Bỏ cặp mâu thuẫn nhãn: code trước khi vá của cặp này lại là code sau khi vá của cặp khác.

Chia tập theo LỖ HỔNG, không theo hàm: mọi hàm của cùng một lỗ hổng (và các lỗ hổng dùng
chung commit vá) nằm cùng một tập. Các phiên bản của cùng một hàm (repo + file + tên) cũng nằm
cùng một tập, để model không "thấy trước" bản vá trong tập test.

Ví dụ:
    python crawler/build_dataset.py
    python crawler/build_dataset.py --max-funcs-per-commit 30 --seed 7
"""
import argparse
import csv
import gzip
import hashlib
import json
import os
import random
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_IN = os.path.join(ROOT, "data", "functions.jsonl")
DEFAULT_OUT = os.path.join(ROOT, "data", "dataset")
NON_HANDWRITTEN_RE = re.compile(r"(^|/)(migrations|third_party|thirdparty|vendor|_vendor|vendored|generated)/|_pb2(_grpc)?\.py$", re.I)

TEST_DIR_RE = re.compile(r"^tests?([_-]|$)|[_-]tests?$|tests$|^testsuites?$|(^|_)testing$|^selftest$|^e2e$|^ropetest$", re.I)
TEST_FILE_RE = re.compile(r"^(tests?|lftest|conftest|testing_utils|test_.*|.*_tests?)\.py$", re.I)
TEST_FUNC_RE = re.compile(r"(^|\.)Test\w*\.(test|setUp|tearDown)|TestCase\.")

INDEX_COLUMNS = [
    "split", "pair_id", "ID", "all_ids", "package", "cwe", "score", "severity",
    "repo", "commit", "file", "function", "lines_before", "lines_after",
]


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def is_test(row):
    *dirs, name = row["file"].split("/")
    return bool(any(TEST_DIR_RE.search(d) for d in dirs) or TEST_FILE_RE.match(name)
                or TEST_FUNC_RE.search(row["function"]))


def squash(code):
    return " ".join(code.split())


def pair_id(row):
    """ID ổn định: không đổi khi bộ lọc thêm hoặc bớt cặp khác."""
    key = "\0".join((row["repo"], row["commit"], row["file"], row["function"], row["code_before"]))
    return "P" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def clean(rows, max_funcs):
    report = {"input_rows": len(rows)}

    rows = [r for r in rows if r["change"] == "modified"]
    report["after_keep_modified"] = len(rows)

    per_commit = Counter((r["ID"], r["commit"]) for r in rows)
    rows = [r for r in rows if per_commit[(r["ID"], r["commit"])] <= max_funcs]
    report[f"after_drop_commits_over_{max_funcs}_funcs"] = len(rows)

    rows = [r for r in rows if not NON_HANDWRITTEN_RE.search(r["file"])]
    report["after_drop_non_handwritten_files"] = len(rows)

    rows = [r for r in rows if not is_test(r)]
    report["after_drop_test_code"] = len(rows)

    rows = [r for r in rows if r["lines_before"] > 2]
    report["after_drop_tiny_functions"] = len(rows)

    rows = [r for r in rows if squash(r["code_before"]) != squash(r["code_after"])]
    report["after_drop_whitespace_only"] = len(rows)

    by_before, ids_for = {}, defaultdict(list)
    for r in rows:
        key = squash(r["code_before"])
        if r["ID"] not in ids_for[key]:
            ids_for[key].append(r["ID"])
        by_before.setdefault(key, r)
    rows = []
    for key, r in by_before.items():
        r = dict(r)
        r["all_ids"] = ids_for[key]
        rows.append(r)
    report["after_dedupe"] = len(rows)

    afters = {squash(r["code_after"]) for r in rows}
    rows = [r for r in rows if squash(r["code_before"]) not in afters]
    report["after_drop_label_conflicts"] = len(rows)
    return rows, report


def split_groups(rows, seed, ratios=(0.8, 0.1, 0.1)):
    """Gom lỗ hổng thành nhóm (union-find theo ID, commit, hàm và code sau khi vá), rồi chia nhóm."""
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for r in rows:
        anchor = f"commit:{r['repo']}/{r['commit']}"
        for vid in r["all_ids"]:
            parent[find(f"id:{vid}")] = find(anchor)
        parent[find(f"fn:{r['repo'].lower()}/{r['file']}/{r['function']}")] = find(anchor)
        # code sau khi vá giống nhau (fork, backport) cũng phải cùng tập
        parent[find(f"after:{squash(r['code_after'])}")] = find(anchor)

    groups = defaultdict(list)
    for i, r in enumerate(rows):
        groups[find(f"commit:{r['repo']}/{r['commit']}")].append(i)

    keys = sorted(groups)
    random.Random(seed).shuffle(keys)
    total, target = len(rows), [ratios[0] * len(rows), (ratios[0] + ratios[1]) * len(rows)]
    split_of, seen = {}, 0
    for k in keys:
        name = "train" if seen < target[0] else ("valid" if seen < target[1] else "test")
        for i in groups[k]:
            split_of[i] = name
        seen += len(groups[k])
    return [split_of[i] for i in range(total)], len(groups)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default=DEFAULT_IN)
    ap.add_argument("--out-dir", default=DEFAULT_OUT)
    ap.add_argument("--max-funcs-per-commit", type=int, default=20)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rows, report = clean(load(args.input), args.max_funcs_per_commit)
    rows.sort(key=lambda r: (r["ID"], r["repo"], r["commit"], r["file"], r["function"]))  # ổn định giữa các lần chạy
    splits, n_groups = split_groups(rows, args.seed)

    os.makedirs(args.out_dir, exist_ok=True)
    handles = {s: gzip.open(os.path.join(args.out_dir, f"{s}.jsonl.gz"), "wt", encoding="utf-8") for s in ("train", "valid", "test")}
    with open(os.path.join(args.out_dir, "index.csv"), "w", encoding="utf-8-sig", newline="") as fi:
        w = csv.DictWriter(fi, fieldnames=INDEX_COLUMNS)
        w.writeheader()
        for r, s in zip(rows, splits):
            out = {
                "pair_id": pair_id(r),
                "ID": r["ID"], "all_ids": r["all_ids"], "package": r["package"], "cwe": r["cwe"],
                "score": r["score"], "severity": r["severity"], "repo": r["repo"], "commit": r["commit"],
                "file": r["file"], "function": r["function"],
                "lines_before": r["lines_before"], "lines_after": r["lines_after"],
                "code_before": r["code_before"], "code_after": r["code_after"],
            }
            handles[s].write(json.dumps(out, ensure_ascii=False) + "\n")
            w.writerow({k: (" | ".join(v) if isinstance(v, list) else ("" if v is None else v))
                        for k, v in {"split": s, **out}.items() if k in INDEX_COLUMNS})
    for h in handles.values():
        h.close()

    cnt = Counter(splits)
    vulns = {s: len({v for r, sp in zip(rows, splits) if sp == s for v in r["all_ids"]}) for s in cnt}
    report.update({
        "max_funcs_per_commit": args.max_funcs_per_commit, "seed": args.seed,
        "groups": n_groups, "pairs": len(rows),
        "vulnerabilities": len({v for r in rows for v in r["all_ids"]}),
        "split_pairs": dict(cnt), "split_vulnerabilities": vulns,
    })
    with open(os.path.join(args.out_dir, "cleaning_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print("[i] Làm sạch:")
    prev = None
    for k, v in report.items():
        if k.startswith(("input", "after")):
            print(f"    {k:40s} {v:>7,}" + (f"   (-{prev - v:,})" if prev is not None else ""))
            prev = v
    print(f"\n[✓] {len(rows):,} cặp hàm từ {report['vulnerabilities']:,} lỗ hổng, chia theo {n_groups:,} nhóm lỗ hổng")
    for s in ("train", "valid", "test"):
        print(f"    {s:5s}: {cnt[s]:>6,} cặp · {vulns.get(s, 0):>5,} lỗ hổng")
    print(f"[✓] Đã ghi vào {args.out_dir}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
