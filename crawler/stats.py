#!/usr/bin/env python3
"""
Bước 4: thống kê bộ dữ liệu và vẽ biểu đồ cho báo cáo/slide.

Đầu vào : data/osv_pypi.jsonl, data/dataset/*.jsonl.gz, data/dataset/cleaning_report.json
Đầu ra  : docs/figures/*.png và docs/statistics.md (bảng số liệu dán thẳng vào báo cáo)

    pip install -r crawler/requirements.txt
    python crawler/stats.py
"""
import gzip
import json
import os
import statistics
import sys
from collections import Counter

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
FIG = os.path.join(ROOT, "docs", "figures")

# Bảng màu: một chuỗi số liệu mỗi biểu đồ -> một màu; chữ dùng màu mực, không dùng màu dữ liệu
SURFACE, INK, INK2, GRID, BLUE = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df", "#2a78d6"

CWE_NAMES = {
    "CWE-22": "Path traversal", "CWE-79": "XSS", "CWE-89": "SQL injection",
    "CWE-94": "Code injection", "CWE-78": "OS command injection", "CWE-77": "Command injection",
    "CWE-918": "SSRF", "CWE-502": "Deserialization", "CWE-400": "Cạn tài nguyên (DoS)",
    "CWE-20": "Kiểm tra đầu vào", "CWE-200": "Lộ thông tin", "CWE-639": "IDOR",
    "CWE-862": "Thiếu phân quyền", "CWE-863": "Phân quyền sai", "CWE-287": "Xác thực sai",
    "CWE-352": "CSRF", "CWE-601": "Open redirect", "CWE-770": "Không giới hạn tài nguyên",
    "CWE-1333": "ReDoS", "CWE-611": "XXE", "CWE-285": "Phân quyền không đúng",
    "CWE-284": "Kiểm soát truy cập", "CWE-74": "Injection", "CWE-913": "Kiểm soát tài nguyên động",
    "CWE-295": "Kiểm tra chứng chỉ", "CWE-1321": "Prototype pollution", "CWE-73": "Kiểm soát đường dẫn",
    "CWE-59": "Symlink", "CWE-434": "Upload file nguy hiểm", "CWE-306": "Thiếu xác thực",
}
SEV_ORDER = ["critical", "high", "medium", "low"]


def setup():
    plt.rcParams.update({
        "font.family": ["Segoe UI", "DejaVu Sans", "Arial", "sans-serif"],
        "font.size": 11, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
        "xtick.color": INK2, "ytick.color": INK2, "text.color": INK,
        "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    })


def finish(ax, title, subtitle=None):
    ax.set_title(title, loc="left", fontsize=14, fontweight="bold", color=INK, pad=22 if subtitle else 10)
    if subtitle:
        ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=10, color=INK2)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)


def save(fig, name):
    os.makedirs(FIG, exist_ok=True)
    path = os.path.join(FIG, name)
    fig.tight_layout()
    fig.savefig(path, dpi=200)
    plt.close(fig)
    return path


def fmt(n):
    return f"{n:,}".replace(",", ".")


def vbar(labels, values, title, subtitle, name, label_every=1):
    fig, ax = plt.subplots(figsize=(9, 4.2))
    bars = ax.bar(labels, values, color=BLUE, width=0.72, edgecolor=SURFACE, linewidth=1)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for i, (b, v) in enumerate(zip(bars, values)):
        if i % label_every == 0 or i == len(values) - 1:
            ax.text(b.get_x() + b.get_width() / 2, v, fmt(v), ha="center", va="bottom", fontsize=9, color=INK2)
    ax.set_yticklabels([])
    finish(ax, title, subtitle)
    return save(fig, name)


def hbar(labels, values, title, subtitle, name):
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(labels) + 1.3))
    y = range(len(labels))[::-1]
    bars = ax.barh(list(y), values, color=BLUE, height=0.7, edgecolor=SURFACE, linewidth=1)
    ax.set_yticks(list(y), labels)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    pad = max(values) * 0.01
    for b, v in zip(bars, values):
        ax.text(v + pad, b.get_y() + b.get_height() / 2, fmt(v), va="center", fontsize=9, color=INK2)
    ax.set_xticklabels([])
    ax.set_xlim(0, max(values) * 1.12)
    finish(ax, title, subtitle)
    return save(fig, name)


def main():
    setup()
    with open(os.path.join(DATA, "osv_pypi.jsonl"), encoding="utf-8") as f:
        vulns = [json.loads(l) for l in f if l.strip()]
    pairs = {}
    for s in ("train", "valid", "test"):
        with gzip.open(os.path.join(DATA, "dataset", f"{s}.jsonl.gz"), "rt", encoding="utf-8") as f:
            pairs[s] = [json.loads(l) for l in f if l.strip()]
    allp = [p for rows in pairs.values() for p in rows]
    with open(os.path.join(DATA, "dataset", "cleaning_report.json"), encoding="utf-8") as f:
        report = json.load(f)

    figs = []
    # 1. Lỗ hổng theo năm
    years = Counter(v["published"][:4] for v in vulns if v["published"][:4].isdigit())
    ys = [str(y) for y in range(2012, 2027)]
    older = sum(c for y, c in years.items() if y < "2012")
    figs.append(vbar(["≤2011"] + ys, [older] + [years.get(y, 0) for y in ys],
                     "Số lỗ hổng PyPI theo năm công bố",
                     f"Nguồn: OSV.dev, {fmt(len(vulns))} lỗ hổng sau khi gộp PYSEC/GHSA",
                     "1_vulns_by_year.png"))

    # 2. Mức độ
    sev = Counter(v["severity"] for v in vulns)
    figs.append(vbar(["Critical", "High", "Medium", "Low"], [sev.get(s, 0) for s in SEV_ORDER],
                     "Phân bố mức độ nghiêm trọng (CVSS)",
                     f"{fmt(sum(sev.get(s, 0) for s in SEV_ORDER))} lỗ hổng có điểm; {fmt(len(vulns) - sum(sev.get(s, 0) for s in SEV_ORDER))} không rõ hoặc 0 điểm",
                     "2_severity.png"))

    # 3. Top CWE trong bộ cặp hàm sạch
    cwe = Counter(c for p in allp for c in p["cwe"]).most_common(12)
    figs.append(hbar([f"{c} · {CWE_NAMES.get(c, '')}".rstrip(" ·") for c, _ in cwe], [n for _, n in cwe],
                     "12 loại lỗi (CWE) phổ biến nhất trong bộ cặp hàm",
                     f"Đếm theo cặp hàm, trên {fmt(len(allp))} cặp đã làm sạch (một cặp có thể có nhiều CWE)",
                     "3_top_cwe.png"))

    # 4. Phễu làm sạch
    steps = [("Hàm trích xuất được", report["input_rows"]),
             ("Chỉ giữ hàm có cả trước/sau", report["after_keep_modified"]),
             (f"Bỏ commit > {report['max_funcs_per_commit']} hàm", report[f"after_drop_commits_over_{report['max_funcs_per_commit']}_funcs"]),
             ("Bỏ migrations/vendor/sinh tự động", report["after_drop_non_handwritten_files"]),
             ("Bỏ code test", report["after_drop_test_code"]),
             ("Bỏ hàm ≤ 2 dòng", report["after_drop_tiny_functions"]),
             ("Bỏ cặp chỉ khác khoảng trắng", report["after_drop_whitespace_only"]),
             ("Bỏ cặp trùng", report["after_dedupe"]),
             ("Bỏ cặp mâu thuẫn nhãn", report["after_drop_label_conflicts"])]
    figs.append(hbar([s for s, _ in steps], [n for _, n in steps],
                     "Các bước làm sạch dữ liệu", "Số cặp hàm còn lại sau từng bước", "4_cleaning_funnel.png"))

    # 5. Độ dài hàm
    lens = [p["lines_before"] for p in allp]
    bins = [(3, 10), (11, 20), (21, 40), (41, 80), (81, 160), (161, 400)]
    figs.append(vbar([f"{a}–{b}" for a, b in bins], [sum(a <= n <= b for n in lens) for a, b in bins],
                     "Độ dài hàm trước khi vá (số dòng)",
                     f"Trung vị {statistics.median(lens):.0f} dòng; CodeBERT đọc tối đa 512 token (~40–60 dòng)",
                     "5_function_length.png"))

    # 6. Top package
    pk = Counter(p["package"][0] for p in allp).most_common(12)
    figs.append(hbar([n for n, _ in pk], [c for _, c in pk], "12 package có nhiều cặp hàm nhất",
                     "Đếm theo cặp hàm đã làm sạch", "6_top_packages.png"))

    write_markdown(vulns, allp, pairs, report, sev, cwe, pk, years, lens)
    print("[✓] Đã vẽ:\n    " + "\n    ".join(os.path.relpath(f, ROOT) for f in figs))
    print("[✓] Đã ghi docs/statistics.md")


def write_markdown(vulns, allp, pairs, report, sev, cwe, pk, years, lens):
    n = len(vulns)
    pct = lambda k: f"{k / n:.0%}"
    with_fix = sum(bool(v["fix_commits"]) for v in vulns)
    L = ["# Thống kê bộ dữ liệu", "",
         "_Tự sinh bởi `python crawler/stats.py`. Đừng sửa tay: chạy lại script khi dữ liệu đổi._", "",
         "## 1. Danh sách lỗ hổng (`data/osv_pypi.csv`)", "",
         "| Chỉ số | Giá trị |", "|---|---|",
         f"| Số lỗ hổng (sau khi gộp PYSEC/GHSA) | {fmt(n)} |",
         f"| Số package PyPI | {fmt(len({p for v in vulns for p in v['package']}))} |",
         f"| Có CVE ID | {fmt(sum(v['ID'].startswith('CVE-') for v in vulns))} ({pct(sum(v['ID'].startswith('CVE-') for v in vulns))}) |",
         f"| Có điểm CVSS | {fmt(sum(v['score'] is not None for v in vulns))} ({pct(sum(v['score'] is not None for v in vulns))}) |",
         f"| Có CWE | {fmt(sum(bool(v['cwe']) for v in vulns))} ({pct(sum(bool(v['cwe']) for v in vulns))}) |",
         f"| Có link commit vá trên GitHub | {fmt(with_fix)} ({pct(with_fix)}) |",
         f"| Năm công bố | {min(years)}–{max(years)} |", "",
         "| Mức độ | Số lỗ hổng |", "|---|---|"]
    L += [f"| {s.capitalize()} | {fmt(sev.get(s, 0))} |" for s in SEV_ORDER]
    L += ["", "## 2. Làm sạch cặp hàm", "", "| Bước | Còn lại | Bị loại |", "|---|---|---|"]
    prev = None
    for k, v in report.items():
        if k.startswith(("input", "after")):
            L.append(f"| `{k}` | {fmt(v)} | {'' if prev is None else fmt(prev - v)} |")
            prev = v
    L += ["", "## 3. Bộ dữ liệu cuối (`data/dataset/`)", "",
          "| Tập | Cặp hàm | Lỗ hổng |", "|---|---|---|"]
    for s in ("train", "valid", "test"):
        L.append(f"| {s} | {fmt(len(pairs[s]))} | {fmt(report['split_vulnerabilities'].get(s, 0))} |")
    L.append(f"| **Tổng** | **{fmt(len(allp))}** | **{fmt(report['vulnerabilities'])}** |")
    L += ["", f"Mỗi cặp cho 2 mẫu khi train (code trước khi vá = có lỗ hổng, sau khi vá = đã vá), "
          f"tức {fmt(2 * len(allp))} mẫu cân bằng 50/50. Độ dài hàm trung vị {statistics.median(lens):.0f} dòng.", "",
          "| CWE | Tên | Số cặp |", "|---|---|---|"]
    L += [f"| {c} | {CWE_NAMES.get(c, '')} | {fmt(k)} |" for c, k in cwe]
    L += ["", "| Package | Số cặp |", "|---|---|"] + [f"| {p} | {fmt(k)} |" for p, k in pk]
    L += ["", "## 4. Biểu đồ", ""] + [f"![{f}](figures/{f})" for f in sorted(os.listdir(FIG)) if f.endswith(".png")]
    with open(os.path.join(ROOT, "docs", "statistics.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
