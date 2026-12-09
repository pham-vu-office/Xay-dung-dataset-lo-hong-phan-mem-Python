#!/usr/bin/env python3
"""Đo model cũ (codebert_vuln, train bằng trainCodeBERT.py trên data.csv, nhận diện 2.624 CVE)
như một bộ phát hiện có lỗ hổng / đã vá trên data/dataset.
Điểm = độ tin cậy cao nhất (softmax), giống app.py; cảnh báo khi >= 0,6.

    python experiments/eval_old_model.py            # tập test, khoảng 3 phút trên CPU
"""
import gzip, json, os, sys, time
import torch

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import trainCodeBERT as T  # noqa: E402
import train_pairs as P  # noqa: E402  (dùng lại hàm đo)

split = sys.argv[1] if len(sys.argv) > 1 else "test"
torch.set_num_threads(8)
model, tok, records, device = T.load_for_inference(os.path.join(REPO, "codebert_vuln"))
ids_known = {r["id"] for r in records}
pairs = [json.loads(l) for l in gzip.open(os.path.join(REPO, "data", "dataset", f"{split}.jsonl.gz"), "rt", encoding="utf-8")]
samples = []
for i, p in enumerate(pairs):
    samples += [(p["code_before"], 1, i), (p["code_after"], 0, i)]
order = sorted(range(len(samples)), key=lambda k: len(samples[k][0]))
conf, top = [0.0] * len(samples), [None] * len(samples)
t0 = time.time()
with torch.no_grad():
    for b in range(0, len(order), 16):
        idx = order[b:b + 16]
        enc = tok([samples[k][0] for k in idx], truncation=True, max_length=T.MAX_LEN, padding=True, return_tensors="pt")
        logits, _ = model(enc["input_ids"], enc["attention_mask"])
        pr = torch.softmax(logits, -1)
        v, a = pr.max(-1)
        for k, vv, aa in zip(idx, v.tolist(), a.tolist()):
            conf[k], top[k] = vv, records[aa]["id"]
dt = time.time() - t0
labels = [s[1] for s in samples]
pid = [s[2] for s in samples]
m = P.metrics(conf, labels, pid, threshold=0.6)
known = [i for i, p in enumerate(pairs) if p["ID"] in ids_known]
hit = sum(top[2 * i] == pairs[i]["ID"] for i in known)
out = {"split": split, "pairs": len(pairs), "samples": len(samples), "seconds": round(dt, 1),
       "threshold": 0.6, **m,
       "flag_rate_before": sum(c >= 0.6 for c, y in zip(conf, labels) if y) / len(pairs),
       "flag_rate_after": sum(c >= 0.6 for c, y in zip(conf, labels) if not y) / len(pairs),
       "pairs_whose_cve_in_training_list": len(known), "top1_cve_correct_on_before": hit}
print(json.dumps(out, indent=2, ensure_ascii=False))
os.makedirs(os.path.join(REPO, "docs", "results"), exist_ok=True)
json.dump(out, open(os.path.join(REPO, "docs", "results", f"old_model_{split}.json"), "w"), indent=2)
