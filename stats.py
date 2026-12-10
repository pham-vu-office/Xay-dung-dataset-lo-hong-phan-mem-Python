#!/usr/bin/env python3
"""
Thống kê data.csv, đối chiếu với OSV và vẽ biểu đồ cho báo cáo.

    pip install matplotlib
    python stats.py        # ghi docs/results/data_stats.json và docs/figures/*.png

Hai biểu đồ cuối (kết quả model) chỉ được vẽ khi đã có docs/results/evaluation.json, tạo bằng evaluate.py.
"""
import collections
import json
import os
import re
import statistics

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from enrich_data import read_data, read_osv

FIG_DIR, RESULT_DIR = "docs/figures", "docs/results"
BLUE, GRAY, INK = "#2f5fd0", "#9aa3b2", "#222222"
CWE_NAMES = {
    "CWE-94": "Chèn code",
    "CWE-400": "Cạn kiệt tài nguyên",
    "CWE-22": "Path traversal",
    "CWE-770": "Cấp phát không giới hạn",
    "CWE-502": "Deserialization không an toàn",
    "CWE-20": "Kiểm tra đầu vào sai",
    "CWE-79": "XSS",
    "CWE-200": "Lộ thông tin",
    "CWE-918": "SSRF",
    "CWE-78": "Chèn lệnh hệ điều hành",
    "CWE-835": "Vòng lặp vô hạn",
    "CWE-1333": "Regex chạy lâu (ReDoS)",
}


def score_of(text):
    """'7.5 High' -> 7.5; 'n/a' -> None"""
    m = re.search(r"\d+(?:\.\d+)?", text or "")
    return float(m.group()) if m else None


def level(score):
    """Mức độ nghiêm trọng theo thang CVSS v3."""
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low" if score > 0 else "None"


def snippet_kind(code):
    if not code:
        return "trống"
    if not re.match(r"^[A-Za-z_][\w.]*(\(\))?$", code):
        return "biểu thức hoặc chuỗi khác"
    if code.endswith("()"):
        return "lời gọi hàm, vd. heappushpop()"
    return "tên có dấu chấm, vd. tarfile.open" if "." in code else "tên đơn, vd. trust_remote_code"


def top(items, n):
    """n giá trị xuất hiện nhiều nhất; bằng nhau thì xếp theo tên để chạy lại cho cùng kết quả."""
    return dict(sorted(collections.Counter(items).items(), key=lambda x: (-x[1], x[0]))[:n])


def collect():
    rows, osv = read_data(), read_osv()
    scores = {r["ID"].strip(): score_of(r["Score"]) for r in rows}
    known = [s for s in scores.values() if s is not None]
    codes = [r["CodeSnippet"].strip() for r in rows]
    matched = {i: osv[i] for i in scores if i in osv}

    both = [(scores[i], float(o["score"])) for i, o in matched.items() if scores[i] is not None and o["score"]]
    split = lambda o, col: {x.strip() for x in o[col].split("|") if x.strip()}
    return {
        "total": len(rows),
        "unique_ids": len(scores),
        "empty": {col: sum(not r[col].strip() for r in rows) for col in rows[0]},
        "no_score": sum(s is None for s in scores.values()),
        "mean_score": round(statistics.mean(known), 2),
        "median_score": statistics.median(known),
        "severity": dict(collections.Counter(level(s) for s in known)),
        "year": dict(sorted(collections.Counter(i.split("-")[1] for i in scores).items())),
        "snippet_kind": dict(collections.Counter(map(snippet_kind, codes)).most_common()),
        "unique_snippets": len({c for c in codes if c}),
        "top_snippets": top((c for c in codes if c), 15),
        "snippet_in_own_text": sum(
            bool(c) and c.rstrip("()") in r["Title"] + " " + r["Description"] for c, r in zip(codes, rows)
        ),
        "osv": {
            "matched": len(matched),
            "with_cwe": sum(bool(o["cwe"]) for o in matched.values()),
            "with_fixed_version": sum(bool(o["fixed_versions"]) for o in matched.values()),
            "with_fix_commit": sum(bool(o["fix_commits"]) for o in matched.values()),
            "both_scores": len(both),
            "same_score": sum(abs(a - b) < 0.05 for a, b in both),
            "same_severity": sum(level(a) == level(b) for a, b in both),
            "mean_abs_diff": round(statistics.mean(abs(a - b) for a, b in both), 2),
        },
        "cwe": top((c for o in matched.values() for c in split(o, "cwe")), 12),
        "packages": len({p for o in matched.values() for p in split(o, "package")}),
        "top_packages": top((p for o in matched.values() for p in split(o, "package")), 10),
    }


# ------------------------------------------------------------------ Biểu đồ
def vn(x):
    """1301 -> '1.301'"""
    return f"{x:,}".replace(",", ".")


def new_chart(height):
    plt.rcParams.update({"font.family": ["Arial", "DejaVu Sans"], "font.size": 10.5, "text.color": INK})
    fig, ax = plt.subplots(figsize=(6.6, height), dpi=220, layout="constrained")
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#bdbdbd")
    ax.tick_params(length=0, colors="#444444")
    ax.set_axisbelow(True)
    return fig, ax


def save(fig, name):
    fig.savefig(f"{FIG_DIR}/{name}.png", facecolor="white")
    plt.close(fig)


def bar_list(name, labels, values, text, color=BLUE, height=None):
    """Biểu đồ cột nằm ngang, giá trị ghi ở đầu cột."""
    fig, ax = new_chart(height or 0.31 * len(values) + 0.3)
    ax.barh(range(len(values)), values, height=0.6, color=color)
    ax.set_yticks(range(len(values)), labels)
    ax.invert_yaxis()
    ax.spines["bottom"].set_visible(False)
    ax.spines["left"].set_visible(True)
    ax.spines["left"].set_color("#bdbdbd")
    ax.set_xticks([])
    ax.set_xlim(0, max(values) * 1.1)
    for i, v in enumerate(values):
        ax.text(v + max(values) * 0.012, i, text(v), va="center")
    save(fig, name)


def chart_years(years, first=2016):
    """Các năm trước `first` có ít CVE nên gộp thành một cột màu xám."""
    years = {int(y): n for y, n in years.items()}
    recent = list(range(first, max(years) + 1))
    labels = [f"{min(years)}–\n{first - 1}", *map(str, recent)]
    values = [sum(n for y, n in years.items() if y < first), *(years.get(y, 0) for y in recent)]
    fig, ax = new_chart(3.0)
    ax.bar(labels, values, width=0.6, color=[GRAY] + [BLUE] * len(recent))
    ax.set_yticks([])
    ax.margins(y=0.09)
    for i, v in enumerate(values):
        ax.text(i, v + 15, vn(v), ha="center")
    save(fig, "cve_theo_nam")


def main():
    os.makedirs(FIG_DIR, exist_ok=True)
    os.makedirs(RESULT_DIR, exist_ok=True)
    stats = collect()
    with open(f"{RESULT_DIR}/data_stats.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)
    print(json.dumps(stats, indent=2, ensure_ascii=False))

    chart_years(stats["year"])
    bar_list("top_cwe", [f"{c}  {CWE_NAMES.get(c, '')}" for c in stats["cwe"]], list(stats["cwe"].values()), vn)
    bar_list("top_package", list(stats["top_packages"]), list(stats["top_packages"].values()), vn)

    path = f"{RESULT_DIR}/evaluation.json"
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            ev = json.load(f)
        pct = lambda v: f"{v:.1f}%".replace(".", ",")
        tests = [
            ("seen_names", "Tên đã học"),
            ("new_context", "Tên đã học trong ngữ cảnh mới"),
            ("real_code_with_name", "Hàm thật có chứa tên"),
            ("real_code", "Toàn bộ hàm thật"),
        ]
        bar_list("do_chinh_xac", [label for _, label in tests], [100 * ev[k]["top1"] for k, _ in tests], pct, height=1.75)
        compare = [
            ("Đúng CVE khi cảnh báo\n(hàm thật có lỗ hổng)", ev["real_code"]["model"]["0.6"]["precision"], ev["real_code"]["name"]["precision"]),
            ("Cảnh báo nhầm\n(hàm của thư viện chuẩn)", ev["stdlib"]["model"]["0.6"]["alert"], ev["stdlib"]["name"]["alert"]),
        ]
        fig, ax = new_chart(2.5)
        for k, (color, label) in enumerate([(BLUE, "Mô hình CodeBERT, ngưỡng 0,6"), (GRAY, "So khớp tên")]):
            for i, row in enumerate(compare):
                value = 100 * row[k + 1]
                ax.barh(i + (k - 0.5) * 0.34, value, height=0.3, color=color, label=label if i == 0 else None)
                ax.text(value + 0.8, i + (k - 0.5) * 0.34, pct(value), va="center")
        ax.set_yticks(range(len(compare)), [row[0] for row in compare])
        ax.invert_yaxis()
        ax.set_xticks([])
        ax.spines["bottom"].set_visible(False)
        ax.spines["left"].set_visible(True)
        ax.spines["left"].set_color("#bdbdbd")
        ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.4, -0.02), ncols=2)
        save(fig, "so_sanh_so_khop_ten")


if __name__ == "__main__":
    main()
