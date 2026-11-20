#!/usr/bin/env python3
"""
Fine-tune CodeBERT on a vulnerability table (ID, Title, Score, Description, CodeSnippet)
and predict ID / score / description from code a developer types.

Train:    python train_codebert.py train --csv data.csv --code-dir . --out codebert_vuln
Predict:  python train_codebert.py predict --model codebert_vuln --code "heapq.heappushpop(h, x)"
          python train_codebert.py predict --model codebert_vuln --file my_module.py
          python train_codebert.py predict --model codebert_vuln            # interactive (end input with a line: END)

Requires: torch, transformers
"""
import argparse
import csv
import json
import os
import random
import re
import sys

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModel, AutoTokenizer

BASE_MODEL = "microsoft/codebert-base"
MAX_LEN = 256


# --------------------------------------------------------------------------- #
# Data loading
# --------------------------------------------------------------------------- #
def parse_score(raw):
    """'7.5 high' -> 7.5 ; returns None if no number found."""
    m = re.search(r"\d+(?:\.\d+)?", raw or "")
    return float(m.group()) if m else None


def severity(score):
    """CVSS v3 qualitative bands."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def load_records(csv_path, code_dir):
    records = []
    with open(csv_path, encoding="utf-8", newline="") as f:
        reader = csv.reader(f, skipinitialspace=True)
        header = next(reader)
        for line_no, row in enumerate(reader, start=2):
            if not row or not any(c.strip() for c in row):
                continue  # blank lines at end of file
            if len(row) != len(header):
                print(f"[warn] line {line_no}: expected {len(header)} columns, got {len(row)}; skipped")
                continue
            rec = dict(zip(header, (c.strip() for c in row)))
            score = parse_score(rec["Score"])
            if score is None:
                print(f"[warn] line {line_no}: cannot parse score '{rec['Score']}'; skipped")
                continue
            snippet = rec["CodeSnippet"]
            path = os.path.join(code_dir, snippet)
            # CodeSnippet may be a file name (code01.py) or an inline name/code (heappushpop()).
            if snippet.endswith(".py") and os.path.isfile(path):
                with open(path, encoding="utf-8", errors="ignore") as cf:
                    code = cf.read()
            else:
                if snippet.endswith(".py"):
                    print(f"[warn] line {line_no}: file '{snippet}' not found in {code_dir}; "
                          f"using the file name as text (add the file to improve results)")
                code = snippet
            records.append(
                {
                    "id": rec["ID"],
                    "title": rec["Title"],
                    "score": score,
                    "severity": severity(score),
                    "description": rec["Description"].strip(),
                    "code": code,
                }
            )
    if not records:
        raise SystemExit("No usable rows found in the CSV.")
    return records


# --------------------------------------------------------------------------- #
# Augmentation (the dataset is tiny, so we generate several views per record)
# --------------------------------------------------------------------------- #
IDENT = re.compile(r"^[A-Za-z_][\w\.]*(\(\))?$")


def augment(code, n=12):
    variants = {code}
    if IDENT.match(code.strip()):
        name = code.strip().rstrip("()")
        short = name.split(".")[-1]
        variants.update(
            {
                name,
                f"{name}()",
                f"{short}(x)",
                f"result = {name}(data)",
                f"def handler(data):\n    return {name}(data)",
                f"def {short}(*args, **kwargs):\n    pass",
                f"import {name.split('.')[0]}\n{name}(value)",
            }
        )
    else:  # real source code: random line windows
        lines = code.splitlines()
        if len(lines) > 4:
            for _ in range(n):
                size = random.randint(max(3, len(lines) // 4), len(lines))
                start = random.randint(0, len(lines) - size)
                variants.add("\n".join(lines[start : start + size]))
    return list(variants)


class VulnDataset(Dataset):
    def __init__(self, records, tokenizer):
        self.items = []
        for label, rec in enumerate(records):
            for text in augment(rec["code"]):
                self.items.append((text, label, rec["score"]))
        self.tok = tokenizer

    def __len__(self):
        return len(self.items)

    def __getitem__(self, i):
        text, label, score = self.items[i]
        enc = self.tok(text, truncation=True, max_length=MAX_LEN, padding="max_length", return_tensors="pt")
        return {
            "input_ids": enc["input_ids"].squeeze(0),
            "attention_mask": enc["attention_mask"].squeeze(0),
            "label": torch.tensor(label),
            "score": torch.tensor(score / 10.0, dtype=torch.float),  # scaled to 0-1
        }


# --------------------------------------------------------------------------- #
# Model: CodeBERT encoder + (record classifier head, score regression head)
# --------------------------------------------------------------------------- #
class CodeBertVuln(nn.Module):
    def __init__(self, num_records, encoder=None):
        super().__init__()
        self.encoder = encoder or AutoModel.from_pretrained(BASE_MODEL)
        hidden = self.encoder.config.hidden_size
        self.drop = nn.Dropout(0.1)
        self.cls_head = nn.Linear(hidden, num_records)  # which known record does this code match?
        self.score_head = nn.Sequential(nn.Linear(hidden, 128), nn.GELU(), nn.Linear(128, 1))

    def forward(self, input_ids, attention_mask):
        out = self.encoder(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
        mask = attention_mask.unsqueeze(-1).float()
        pooled = (out * mask).sum(1) / mask.sum(1).clamp(min=1)  # mean pooling
        pooled = self.drop(pooled)
        return self.cls_head(pooled), torch.sigmoid(self.score_head(pooled)).squeeze(-1)


# --------------------------------------------------------------------------- #
# Train
# --------------------------------------------------------------------------- #
def train(args):
    random.seed(42)
    torch.manual_seed(42)
    device = "cuda" if torch.cuda.is_available() else "cpu"

    records = load_records(args.csv, args.code_dir)
    print(f"Loaded {len(records)} records; training on {device}")

    tok = AutoTokenizer.from_pretrained(BASE_MODEL)
    ds = VulnDataset(records, tok)
    dl = DataLoader(ds, batch_size=args.batch_size, shuffle=True)

    model = CodeBertVuln(len(records)).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    total = len(dl) * args.epochs
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / max(1, total * 0.1)) * max(0.0, 1 - s / total))
    ce, mse = nn.CrossEntropyLoss(), nn.MSELoss()

    for epoch in range(1, args.epochs + 1):
        model.train()
        loss_sum = correct = n = 0
        for b in dl:
            b = {k: v.to(device) for k, v in b.items()}
            logits, score_pred = model(b["input_ids"], b["attention_mask"])
            loss = ce(logits, b["label"]) + 5.0 * mse(score_pred, b["score"])
            opt.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            sched.step()
            loss_sum += loss.item() * len(b["label"])
            correct += (logits.argmax(-1) == b["label"]).sum().item()
            n += len(b["label"])
        print(f"epoch {epoch:02d}/{args.epochs}  loss {loss_sum / n:.4f}  record-acc {correct / n:.3f}")

    os.makedirs(args.out, exist_ok=True)
    model.encoder.save_pretrained(args.out)
    tok.save_pretrained(args.out)
    torch.save({"cls_head": model.cls_head.state_dict(), "score_head": model.score_head.state_dict()},
               os.path.join(args.out, "heads.pt"))
    with open(os.path.join(args.out, "records.json"), "w", encoding="utf-8") as f:
        json.dump([{k: r[k] for k in ("id", "title", "score", "severity", "description")} for r in records],
                  f, indent=2, ensure_ascii=False)
    print(f"Saved model to {args.out}/")


# --------------------------------------------------------------------------- #
# Predict
# --------------------------------------------------------------------------- #
def load_for_inference(model_dir):
    device = "cuda" if torch.cuda.is_available() else "cpu"
    with open(os.path.join(model_dir, "records.json"), encoding="utf-8") as f:
        records = json.load(f)
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = CodeBertVuln(len(records), encoder=AutoModel.from_pretrained(model_dir))
    heads = torch.load(os.path.join(model_dir, "heads.pt"), map_location="cpu")
    model.cls_head.load_state_dict(heads["cls_head"])
    model.score_head.load_state_dict(heads["score_head"])
    return model.to(device).eval(), tok, records, device


@torch.no_grad()
def predict_code(code, model, tok, records, device, top_k=3, min_conf=0.0):
    enc = tok(code, truncation=True, max_length=MAX_LEN, return_tensors="pt").to(device)
    logits, score = model(enc["input_ids"], enc["attention_mask"])
    probs = torch.softmax(logits, -1).squeeze(0)
    top = probs.topk(min(top_k, len(records)))
    best = records[top.indices[0].item()]
    pred_score = round(score.item() * 10, 1)
    return {
        "id": best["id"],
        "title": best["title"],
        "score": pred_score,
        "severity": severity(pred_score),
        "description": best["description"],
        "confidence": round(top.values[0].item(), 3),
        "alternatives": [
            {"id": records[i]["id"], "confidence": round(p, 3)}
            for p, i in zip(top.values.tolist()[1:], top.indices.tolist()[1:])
        ],
    }


def predict(args):
    model, tok, records, device = load_for_inference(args.model)

    def run(code):
        res = predict_code(code, model, tok, records, device)
        if res["confidence"] < args.threshold:
            res["note"] = "Low confidence: this code does not closely match any known vulnerability."
        print(json.dumps(res, indent=2, ensure_ascii=False))

    if args.code:
        run(args.code)
    elif args.file:
        with open(args.file, encoding="utf-8", errors="ignore") as f:
            run(f.read())
    else:
        print("Paste code, then a line containing only END (Ctrl+C to quit).")
        while True:
            buf = []
            for line in iter(input, "END"):
                buf.append(line)
            run("\n".join(buf))


# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("train")
    t.add_argument("--csv", default="data.csv")
    t.add_argument("--code-dir", default=".", help="folder containing code01.py, code02.py, ...")
    t.add_argument("--out", default="codebert_vuln")
    t.add_argument("--epochs", type=int, default=30)
    t.add_argument("--batch-size", type=int, default=8)
    t.add_argument("--lr", type=float, default=3e-5)
    t.set_defaults(fn=train)

    q = sub.add_parser("predict")
    q.add_argument("--model", default="codebert_vuln")
    q.add_argument("--code", help="code snippet as a string")
    q.add_argument("--file", help="path to a source file")
    q.add_argument("--threshold", type=float, default=0.5, help="below this confidence, add a warning note")
    q.set_defaults(fn=predict)

    a = p.parse_args()
    a.fn(a)