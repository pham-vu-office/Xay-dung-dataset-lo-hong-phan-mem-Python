#!/usr/bin/env python3
"""Chạy Bandit (công cụ quét tĩnh cho Python) trên từng hàm của data/dataset.
Mỗi hàm được ghi ra một file riêng (đã bỏ thụt lề) trong thư mục tạm, quét một lần,
rồi đếm cảnh báo trước/sau khi vá. Code chỉ được Bandit phân tích cú pháp, không được chạy.

    pip install bandit
    python experiments/bandit_baseline.py           # tập test, vài giây
"""
import collections, gzip, json, os, shutil, subprocess, sys, tempfile, textwrap

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
split = sys.argv[1] if len(sys.argv) > 1 else "test"
pairs = [json.loads(l) for l in gzip.open(os.path.join(REPO, "data", "dataset", f"{split}.jsonl.gz"), "rt", encoding="utf-8")]
d = tempfile.mkdtemp(prefix="bandit_src_")
for i, p in enumerate(pairs):
    for tag, code in (("b", p["code_before"]), ("a", p["code_after"])):
        open(os.path.join(d, f"{i:05d}_{tag}.py"), "w", encoding="utf-8").write(textwrap.dedent(code) + "\n")
res = subprocess.run([sys.executable, "-m", "bandit", "-r", d, "-f", "json", "-q"], capture_output=True, text=True, encoding="utf-8")
rep = json.loads(res.stdout)
hits = collections.defaultdict(list)
for r in rep["results"]:
    hits[os.path.basename(r["filename"])].append(r)
errors = {os.path.basename(e["filename"]) for e in rep.get("errors", [])}

def flagged(i, tag, min_sev="LOW"):
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    return any(order[h["issue_severity"]] >= order[min_sev] for h in hits[f"{i:05d}_{tag}.py"])

out = {"split": split, "pairs": len(pairs), "parse_errors": len(errors)}
for sev in ("LOW", "MEDIUM", "HIGH"):
    b = sum(flagged(i, "b", sev) for i in range(len(pairs)))
    a = sum(flagged(i, "a", sev) for i in range(len(pairs)))
    only_b = sum(flagged(i, "b", sev) and not flagged(i, "a", sev) for i in range(len(pairs)))
    tp, fp = b, a
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / len(pairs)
    out[f"min_{sev.lower()}"] = {"flag_before": b, "flag_after": a, "recall": rec, "precision": prec,
                                 "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0,
                                 "warning_disappears_after_fix": only_b}
tests = collections.Counter(h["test_id"] + " " + h["test_name"] for k, v in hits.items() if k.endswith("_b.py") for h in v)
out["top_tests_on_before"] = tests.most_common(10)
# Bandit có bắt được loại lỗi nào tốt hơn không
by_cwe = collections.defaultdict(lambda: [0, 0])
for i, p in enumerate(pairs):
    for c in p["cwe"] or ["(không có)"]:
        by_cwe[c][0] += 1
        by_cwe[c][1] += flagged(i, "b", "MEDIUM") and not flagged(i, "a", "MEDIUM")
out["medium_fixed_by_cwe_top"] = sorted(([c, n, k] for c, (n, k) in by_cwe.items()), key=lambda x: -x[1])[:12]
print(json.dumps(out, indent=2, ensure_ascii=False))
shutil.rmtree(d, ignore_errors=True)
os.makedirs(os.path.join(REPO, "docs", "results"), exist_ok=True)
json.dump(out, open(os.path.join(REPO, "docs", "results", f"bandit_{split}.json"), "w", encoding="utf-8"), indent=2, ensure_ascii=False)
