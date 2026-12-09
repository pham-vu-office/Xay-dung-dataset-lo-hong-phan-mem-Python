#!/usr/bin/env python3
"""Baseline nhẹ: TF-IDF trên token code + logistic regression, bài toán có lỗ hổng (1) / đã vá (0).
Chạy vài giây trên CPU. Dùng làm mốc dưới: CodeBERT phải vượt mốc này mới có ý nghĩa.

    pip install scikit-learn
    python experiments/tfidf_baseline.py
"""
import gzip, json, os, re, sys, textwrap, time

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from train_pairs import metrics  # noqa: E402  (cùng cách đo với train_pairs.py)

TOKEN = re.compile(r"[A-Za-z_]\w*|\d+|==|!=|<=|>=|\*\*|//|->|[^\s\w]")


def load(split):
    pairs = [json.loads(l) for l in gzip.open(os.path.join(ROOT, "data", "dataset", f"{split}.jsonl.gz"), "rt", encoding="utf-8")]
    x, y, pid = [], [], []
    for i, p in enumerate(pairs):
        for code, label in ((p["code_before"], 1), (p["code_after"], 0)):
            x.append(textwrap.dedent(code))
            y.append(label)
            pid.append(i)
    return x, y, pid


def main():
    t0 = time.time()
    (xtr, ytr, _), (xva, yva, pva), (xte, yte, pte) = load("train"), load("valid"), load("test")
    vec = TfidfVectorizer(tokenizer=TOKEN.findall, lowercase=False, token_pattern=None,
                          ngram_range=(1, 2), min_df=2, max_features=200_000, sublinear_tf=True)
    a, b, c = vec.fit_transform(xtr), vec.transform(xva), vec.transform(xte)
    best = None
    for C in (0.1, 1.0, 10.0):  # chọn theo AUC trên valid, không nhìn test
        clf = LogisticRegression(C=C, max_iter=2000).fit(a, ytr)
        m = metrics(clf.predict_proba(b)[:, 1].tolist(), yva, pva)
        print(f"C={C}: valid AUC {m['roc_auc']:.3f} · đúng theo cặp {m['pair_accuracy']:.3f}")
        if best is None or m["roc_auc"] > best[0]["roc_auc"]:
            best = (m, C, clf)
    valid_m, C, clf = best
    test_m = metrics(clf.predict_proba(c)[:, 1].tolist(), yte, pte)
    out = {"model": "TF-IDF (1-2 gram token) + LogisticRegression", "C": C, "valid": valid_m, "test": test_m,
           "seconds": round(time.time() - t0, 1)}
    print(json.dumps(out["test"], indent=2))
    os.makedirs(os.path.join(ROOT, "docs", "results"), exist_ok=True)
    json.dump(out, open(os.path.join(ROOT, "docs", "results", "tfidf_baseline.json"), "w"), indent=2)


if __name__ == "__main__":
    main()
