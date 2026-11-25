#!/usr/bin/env python3
"""
Bước 5: lấy mẫu ngẫu nhiên các cặp hàm để KIỂM TRA THỦ CÔNG chất lượng nhãn.

Câu hỏi cần trả lời cho mỗi mẫu: "Thay đổi trong hàm này có thật sự là (một phần của)
bản vá lỗ hổng không, hay chỉ là sửa linh tinh đi kèm (refactor, đổi tên, log, type hint...)?"

Đầu ra: docs/manual_review/sample.csv (mở bằng Excel hoặc import vào Google Sheets)
    Điền cột `lien_quan`: Co / Khong / Khong_chac, và `ghi_chu` nếu cần.
Sau khi điền xong, chạy lại với --score để tính tỉ lệ nhãn đúng:
    python crawler/sample_review.py                 # tạo file mẫu (100 cặp)
    python crawler/sample_review.py --score         # đọc file đã điền, in kết quả
"""
import argparse
import csv
import difflib
import gzip
import json
import math
import os
import random
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET = os.path.join(ROOT, "data", "dataset")
OUT = os.path.join(ROOT, "docs", "manual_review", "sample.csv")
COLUMNS = ["stt", "pair_id", "ID", "cwe", "severity", "function", "file", "commit_url",
           "advisory_url", "diff", "lien_quan", "ghi_chu", "nguoi_danh_gia"]


def make_sample(n, seed):
    rows = []
    for s in ("train", "valid", "test"):
        with gzip.open(os.path.join(DATASET, f"{s}.jsonl.gz"), "rt", encoding="utf-8") as f:
            rows += [json.loads(l) for l in f if l.strip()]
    rows.sort(key=lambda r: r["pair_id"])
    picked = random.Random(seed).sample(rows, n)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    if os.path.isfile(OUT):
        sys.exit(f"[!] {OUT} đã tồn tại (có thể đã có người điền). Xoá hoặc đổi tên file trước khi tạo lại.")
    with open(OUT, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for i, r in enumerate(picked, 1):
            diff = "".join(difflib.unified_diff(
                r["code_before"].splitlines(True), r["code_after"].splitlines(True),
                "truoc_khi_va", "sau_khi_va", n=2))
            vid = r["ID"]
            adv = f"https://osv.dev/vulnerability/{vid}"
            w.writerow({
                "stt": i, "pair_id": r["pair_id"], "ID": vid, "cwe": " | ".join(r["cwe"]),
                "severity": r["severity"], "function": r["function"], "file": r["file"],
                "commit_url": f"{r['repo']}/commit/{r['commit']}", "advisory_url": adv,
                "diff": diff[:30000],  # giới hạn ô của Excel/Sheets
                "lien_quan": "", "ghi_chu": "", "nguoi_danh_gia": "",
            })
    print(f"[✓] Đã tạo {OUT} với {n} cặp (seed={seed})")
    print("    Điền cột lien_quan = Co / Khong / Khong_chac, rồi chạy lại với --score")


def score():
    with open(OUT, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    norm = {"co": "Co", "có": "Co", "yes": "Co", "khong": "Khong", "không": "Khong", "no": "Khong",
            "khong_chac": "Khong_chac", "không chắc": "Khong_chac", "khong chac": "Khong_chac"}
    labels = Counter(norm.get(r["lien_quan"].strip().lower(), "Chua_dien") for r in rows)
    done = labels["Co"] + labels["Khong"]
    print(f"Đã đánh giá: {done + labels['Khong_chac']}/{len(rows)}  ({dict(labels)})")
    print("Người đánh giá:", dict(Counter(r.get("nguoi_danh_gia", "").strip() or "chua ghi" for r in rows)))
    if done:
        p = labels["Co"] / done
        half = 1.96 * math.sqrt(p * (1 - p) / done)  # khoảng tin cậy 95% (xấp xỉ chuẩn)
        print(f"Tỉ lệ nhãn đúng (bỏ qua Khong_chac): {p:.1%}  ± {half:.1%}  (95% CI, n={done})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--score", action="store_true", help="tính tỉ lệ nhãn đúng từ file đã điền")
    a = ap.parse_args()
    score() if a.score else make_sample(a.n, a.seed)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
