#!/usr/bin/env python3
"""Chấm lại CodeBERT (train_pairs.py) trên tập test và so với TF-IDF, mốc độ dài.
Khoảng tin cậy 95% tính bằng bootstrap theo lỗ hổng: các cặp của cùng một lỗ hổng được lấy cùng nhau.

    python experiments/compare_codebert.py <thư mục codebert_pairs>
"""
import json, os, random, sys, time

import torch
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from train_pairs import DATA, collate, load_model, load_pairs, make_samples, metrics  # noqa: E402
from tfidf_baseline import TOKEN, load  # noqa: E402


@torch.no_grad()
def codebert_scores(path, pairs):
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model, tok, cfg = load_model(path, device)
    samples, _ = make_samples(pairs, tok, cfg["max_len"], False)
    same = {samples[i][2] for i in range(0, len(samples), 2) if samples[i][0] == samples[i + 1][0]}
    order = sorted(range(len(samples)), key=lambda i: len(samples[i][0]))
    out, fn, t0 = [0.0] * len(samples), collate(tok.pad_token_id), time.time()
    for k in range(0, len(order), 8):
        idx = order[k:k + 8]
        ids, mask, _, _ = fn([samples[i] for i in idx])
        prob = torch.softmax(model(input_ids=ids.to(device), attention_mask=mask.to(device)).logits.float(), -1)[:, 1]
        for i, s in zip(idx, prob.tolist()):
            out[i] = s
        if k % 400 == 0:
            print(f"  {k}/{len(order)} · {time.time() - t0:.0f}s", flush=True)
    return out, same


def main():
    pairs = load_pairs("test", DATA)
    xtr, ytr, _ = load("train")
    xte, y, pid = load("test")
    with open(os.path.join(ROOT, "docs", "results", "tfidf_baseline.json")) as f:
        C = json.load(f)["C"]
    vec = TfidfVectorizer(tokenizer=TOKEN.findall, lowercase=False, token_pattern=None,
                          ngram_range=(1, 2), min_df=2, max_features=200_000, sublinear_tf=True)
    clf = LogisticRegression(C=C, max_iter=2000).fit(vec.fit_transform(xtr), ytr)
    cb, same = codebert_scores(sys.argv[1], pairs)
    scores = {"codebert": cb, "tfidf": clf.predict_proba(vec.transform(xte))[:, 1].tolist(),
              "length": [-len(c) for p in pairs for c in (p["code_before"], p["code_after"])]}

    def measure(chosen):  # chosen: danh sách số thứ tự cặp, có thể lặp lại
        lab = [1, 0] * len(chosen)
        ids = [k for k in range(len(chosen)) for _ in (0, 1)]
        return {n: metrics([s[2 * i + j] for i in chosen for j in (0, 1)], lab, ids) for n, s in scores.items()}

    full = measure(range(len(pairs)))
    visible = measure([i for i in range(len(pairs)) if i not in same])
    groups = {}
    for i, p in enumerate(pairs):
        groups.setdefault(p["ID"], []).append(i)
    groups, rng = list(groups.values()), random.Random(42)
    draws = []
    for _ in range(1000):
        m = measure([i for g in rng.choices(groups, k=len(groups)) for i in g])
        draws.append({**{f"{n}_{k}": m[n][k] for n in m for k in ("roc_auc", "pair_accuracy")},
                      "auc_codebert_minus_tfidf": m["codebert"]["roc_auc"] - m["tfidf"]["roc_auc"],
                      "auc_codebert_minus_length": m["codebert"]["roc_auc"] - m["length"]["roc_auc"],
                      "pair_codebert_minus_tfidf": m["codebert"]["pair_accuracy"] - m["tfidf"]["pair_accuracy"],
                      "pair_codebert_minus_length": m["codebert"]["pair_accuracy"] - m["length"]["pair_accuracy"]})
    ci = {}
    for k in draws[0]:
        v = sorted(d[k] for d in draws)
        ci[k] = [round(v[25], 4), round(v[974], 4)]
    out = {"test": full, "pairs_identical_after_truncation": len(same),
           "test_without_identical_pairs": visible, "bootstrap_95ci_by_vuln": ci}
    print(json.dumps(out, indent=2))
    with open(os.path.join(ROOT, "docs", "results", "codebert_pairs_compare.json"), "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
