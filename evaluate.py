#!/usr/bin/env python3
"""
Đánh giá model codebert_vuln bằng code mà model chưa thấy khi huấn luyện.

    python evaluate.py            # in kết quả và ghi vào docs/results/evaluation.json (CPU: khoảng 30 phút)

Các phép đo:
  seen_names          : đưa đúng chuỗi CodeSnippet trong data.csv (dữ liệu huấn luyện, chỉ để biết model nhớ được bao nhiêu).
  new_context         : đặt tên đó vào 3 đoạn code không có trong hàm augment() của trainCodeBERT.py.
  real_code           : hàm có lỗ hổng lấy từ commit vá trên GitHub (data/dataset), chỉ xét CVE có CodeSnippet.
  real_code_with_name : phần của real_code mà hàm có chứa tên trong CodeSnippet.
  stdlib              : hàm của thư viện chuẩn Python, coi là code bình thường nên mọi cảnh báo được tính là nhầm.
  before_fix/after_fix: cùng một hàm trước và sau khi vá, để xem model có phân biệt được không.
  cvss_*              : sai số điểm CVSS so với cách luôn đoán điểm trung bình.

Ba cách cảnh báo được so sánh:
  model    : như app.py, cảnh báo khi xác suất của CVE đứng đầu đạt ngưỡng.
  grouped  : cộng xác suất của các CVE dùng chung CodeSnippet (vd. eval()) rồi mới so với ngưỡng.
  name     : không dùng model, cảnh báo khi code có chứa tên trong CodeSnippet.
"""
import ast
import collections
import glob
import gzip
import json
import os
import random
import re
import statistics
import sysconfig
import textwrap

import torch

from trainCodeBERT import IDENT, MAX_LEN, augment, load_for_inference, load_records

MODEL_DIR = os.environ.get("MODEL_DIR", "codebert_vuln")
THRESHOLDS = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95]  # app.py và extension mặc định dùng 0.6
OUT = "docs/results/evaluation.json"

# Ba ngữ cảnh mới, khác với các mẫu trong augment()
CONTEXTS = [
    "def load_config(path):\n    with open(path) as f:\n        content = f.read()\n    return {name}(content)",
    "class Worker:\n    def run(self, item):\n        try:\n            output = {name}(item, timeout=30)\n"
    "        except ValueError:\n            output = None\n        return output",
    "def main():\n    args = parse_args()\n    value = {name}(args.input)\n    print(value)",
]


def bare_name(code):
    """'heappushpop()' -> 'heappushpop'"""
    return code.strip().rstrip("()")


def load_pairs():
    """Các cặp hàm trước/sau khi vá."""
    pairs = []
    for split in ("train", "valid", "test"):
        with gzip.open(f"data/dataset/{split}.jsonl.gz", "rt", encoding="utf-8") as f:
            pairs += [{**json.loads(line), "split": split} for line in f]
    return pairs


def stdlib_functions(limit=3000):
    """Lấy ngẫu nhiên các hàm của thư viện chuẩn Python (bỏ phần test)."""
    root = sysconfig.get_paths()["stdlib"]
    found = []
    for path in sorted(glob.glob(os.path.join(root, "**", "*.py"), recursive=True)):
        rel = os.path.relpath(path, root).replace("\\", "/")
        if re.search(r"(^|/)(site-packages|test|tests|idlelib|turtledemo|__pycache__|ensurepip|lib2to3)(/|$)", rel):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                source = f.read()
            tree = ast.parse(source)
        except (SyntaxError, UnicodeDecodeError, ValueError):
            continue
        lines = source.splitlines()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno - node.lineno >= 2:
                found.append("\n".join(lines[node.lineno - 1 : node.end_lineno]))
    random.Random(42).shuffle(found)
    return found[:limit]


class Evaluator:
    def __init__(self):
        self.records = load_records("data.csv", ".")
        self.model, self.tok, saved, self.device = load_for_inference(MODEL_DIR)
        assert [r["id"] for r in self.records] == [r["id"] for r in saved], "data.csv và records.json không cùng thứ tự"

        # Nhiều CVE có cùng CodeSnippet, nên mọi CVE dùng chung chuỗi đó đều được tính là đúng
        self.same_code = collections.defaultdict(set)
        for i, r in enumerate(self.records):
            if r["code"]:
                self.same_code[r["code"]].add(i)
        self.group = torch.arange(len(self.records))
        self.by_name = collections.defaultdict(set)
        for code, members in self.same_code.items():
            self.group[list(members)] = min(members)
            self.by_name[bare_name(code)] |= members
        longest_first = sorted(self.by_name, key=len, reverse=True)
        self.name_pattern = re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, longest_first)) + r")(?!\w)")
        self.report = {}

    @torch.no_grad()
    def predict(self, texts, batch_size=16):
        """Với từng đoạn code trả về: 5 lớp đứng đầu, xác suất lớp đầu, nhóm đứng đầu, xác suất nhóm, điểm CVSS."""
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))  # gom đoạn dài gần nhau để chạy nhanh hơn
        out = [None] * len(texts)
        for start in range(0, len(order), batch_size):
            idx = order[start : start + batch_size]
            enc = self.tok([texts[i] for i in idx], truncation=True, max_length=MAX_LEN, padding=True, return_tensors="pt")
            enc = enc.to(self.device)
            logits, score = self.model(enc["input_ids"], enc["attention_mask"])
            probs = torch.softmax(logits, -1).cpu()
            top = probs.topk(5)
            grouped = torch.zeros_like(probs).index_add_(1, self.group, probs).max(-1)
            for row, i in enumerate(idx):
                out[i] = {
                    "top5": top.indices[row].tolist(),
                    "prob": top.values[row][0].item(),
                    "group": grouped.indices[row].item(),
                    "group_prob": grouped.values[row].item(),
                    "score": score[row].item() * 10,
                }
        return out

    def match_name(self, text):
        """Cách so khớp tên: lấy tên dài nhất có trong code, trả về các CVE có tên đó (hoặc None)."""
        found = self.name_pattern.findall(text)
        return self.by_name[max(found, key=len)] if found else None

    def run(self, name, texts, truths=None):
        """truths[i] là tập CVE được chấp nhận là đúng cho đoạn code thứ i; None nếu chỉ đếm cảnh báo."""
        preds = self.predict(texts)
        self.report[name] = self.summarize(texts, preds, truths)
        print(f"== {name}\n{json.dumps(self.report[name], indent=1)}", flush=True)
        return preds

    def summarize(self, texts, preds, truths=None):
        n = len(texts)

        def alerts(flags, correct):
            result = {"alert": sum(flags) / n}
            if truths:
                hits = [c for f, c in zip(flags, correct) if f]
                result["precision"] = sum(hits) / len(hits) if hits else None
            return result

        named = [self.match_name(t) for t in texts]
        ok = {"model": None, "grouped": None, "name": None}
        result = {"n": n}
        if truths:
            ok["model"] = [p["top5"][0] in t for p, t in zip(preds, truths)]
            ok["grouped"] = [p["group"] in t for p, t in zip(preds, truths)]
            ok["name"] = [bool(m and m & t) for m, t in zip(named, truths)]
            result["top1"] = sum(ok["model"]) / n
            result["top5"] = sum(bool(set(p["top5"]) & t) for p, t in zip(preds, truths)) / n
            result["top1_grouped"] = sum(ok["grouped"]) / n
        result["model"] = {th: alerts([p["prob"] >= th for p in preds], ok["model"]) for th in THRESHOLDS}
        result["grouped"] = {th: alerts([p["group_prob"] >= th for p in preds], ok["grouped"]) for th in THRESHOLDS}
        result["name"] = alerts([m is not None for m in named], ok["name"])
        return result


def main():
    ev = Evaluator()
    records, report = ev.records, ev.report
    with_code = [i for i, r in enumerate(records) if r["code"]]
    report["data"] = {
        "records": len(records),
        "records_with_code": len(with_code),
        "unique_code": len(ev.same_code),
        "training_texts": sum(len(augment(r["code"])) for r in records),
    }

    # Tên đã học
    preds = ev.run("seen_names", [records[i]["code"] for i in with_code], [ev.same_code[records[i]["code"]] for i in with_code])
    mean_score = statistics.mean(r["score"] for r in records)

    def cvss_error(preds, truth):
        return {
            "n": len(truth),
            "model": statistics.mean(abs(p["score"] - t) for p, t in zip(preds, truth)),
            "always_mean": statistics.mean(abs(mean_score - t) for t in truth),
        }

    report["cvss_seen"] = cvss_error(preds, [records[i]["score"] for i in with_code])

    # Ngữ cảnh mới (chỉ áp dụng khi CodeSnippet là tên hàm, lớp hoặc biến)
    texts, truths = [], []
    for i in with_code:
        if IDENT.match(records[i]["code"].strip()):
            for ctx in CONTEXTS:
                texts.append(ctx.format(name=bare_name(records[i]["code"])))
                truths.append(ev.same_code[records[i]["code"]])
    ev.run("new_context", texts, truths)

    # Code thật từ commit vá
    index = {r["id"]: i for i, r in enumerate(records)}
    pairs = load_pairs()
    real, truths, has_name, cves = [], [], [], set()
    for p in pairs:
        known = [index[x] for x in {p["ID"], *(p.get("all_ids") or [])} if x in index and records[index[x]]["code"]]
        if known:
            real.append(p)
            cves.update(known)
            truths.append(set().union(*(ev.same_code[records[i]["code"]] for i in known)))
            has_name.append(any(bare_name(records[i]["code"]).split(".")[-1] in p["code_before"] for i in known))
    texts = [textwrap.dedent(p["code_before"]) for p in real]
    preds = ev.run("real_code", texts, truths)
    report["real_code"]["cves"] = len(cves)
    sub = [k for k, ok in enumerate(has_name) if ok]
    report["real_code_with_name"] = ev.summarize([texts[k] for k in sub], [preds[k] for k in sub], [truths[k] for k in sub])
    print("== real_code_with_name\n" + json.dumps(report["real_code_with_name"], indent=1), flush=True)
    best = sorted(range(len(real)), key=lambda k: -preds[k]["prob"])
    report["real_code_top_alerts"] = [
        {
            "predicted": records[preds[k]["top5"][0]]["id"],
            "actual": real[k]["ID"],
            "correct": preds[k]["top5"][0] in truths[k],
            "confidence": round(preds[k]["prob"], 3),
            "package": real[k]["package"],
            "function": real[k]["function"],
        }
        for k in best[:40]
    ]

    # Code bình thường
    texts = stdlib_functions()
    preds = ev.run("stdlib", texts)
    best = sorted(range(len(texts)), key=lambda k: -preds[k]["prob"])
    report["stdlib_top_alerts"] = [
        {
            "predicted": records[preds[k]["top5"][0]]["id"],
            "code_snippet": records[preds[k]["top5"][0]]["code"],
            "confidence": round(preds[k]["prob"], 3),
            "function": texts[k].strip().splitlines()[0],
        }
        for k in best[:40]
    ]

    # Trước và sau khi vá, trên tập test
    test = [p for p in pairs if p["split"] == "test"]
    ev.run("before_fix", [textwrap.dedent(p["code_before"]) for p in test])
    ev.run("after_fix", [textwrap.dedent(p["code_after"]) for p in test])

    # Điểm CVSS của những lỗ hổng không có trong data.csv
    unseen = [p for p in pairs if not {p["ID"], *(p.get("all_ids") or [])} & set(index) and p.get("score")]
    preds = ev.predict([textwrap.dedent(p["code_before"]) for p in unseen])
    report["cvss_unseen"] = cvss_error(preds, [float(p["score"]) for p in unseen])
    print("== cvss", json.dumps({k: report[k] for k in ("cvss_seen", "cvss_unseen")}, indent=1), flush=True)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"Đã ghi {OUT}")


if __name__ == "__main__":
    main()
