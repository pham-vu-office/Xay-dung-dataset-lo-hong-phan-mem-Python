#!/usr/bin/env python3
"""
Fine-tune CodeBERT để phân loại một hàm Python: CÓ LỖ HỔNG (1) hay ĐÃ VÁ (0).

Dữ liệu: data/dataset/{train,valid,test}.jsonl.gz (tạo bởi crawler/build_dataset.py).
Mỗi cặp cho hai mẫu: code_before -> 1, code_after -> 0.

Chạy thử vài phút (dùng được cả CPU):
    python train_pairs.py train --smoke
Train thật (cần GPU NVIDIA và PyTorch bản CUDA):
    python train_pairs.py train
    python train_pairs.py train --batch-size 4 --grad-accum 4      # GPU 4 GB
Đo lại trên tập test / dự đoán một file:
    python train_pairs.py test
    python train_pairs.py predict --file duong_dan/file.py

Quy tắc: chọn epoch theo ROC-AUC trên valid; tập test chỉ được dùng một lần ở cuối.
Không dùng F1 để chọn, vì luôn đoán "có lỗ hổng" đã được F1 = 0,667.
"Đúng theo cặp" phải so với mốc chỉ dùng độ dài (khoảng 0,76 trên test), không phải 0,5.

Cần: torch, transformers
"""
import argparse
import gzip
import json
import os
import random
import sys
import textwrap
import time

import torch
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, AutoTokenizer

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data", "dataset")
OUT = os.path.join(HERE, "codebert_pairs")
BASE_MODEL = "microsoft/codebert-base"


# --------------------------------------------------------------------------- #
# Dữ liệu
# --------------------------------------------------------------------------- #
def load_pairs(split, data_dir, limit=None):
    path = os.path.join(data_dir, f"{split}.jsonl.gz")
    with gzip.open(path, "rt", encoding="utf-8") as f:
        pairs = [json.loads(line) for line in f if line.strip()]
    return pairs[:limit] if limit else pairs


def encode(tok, code, max_len):
    return tok(textwrap.dedent(code).strip(), truncation=True, max_length=max_len)["input_ids"]


def make_samples(pairs, tok, max_len, drop_identical):
    """[(input_ids, nhãn, số thứ tự cặp)]. Hàm dài bị cắt ở max_len, nên có cặp mà phần khác
    nhau bị cắt mất: hai mẫu giống hệt nhưng trái nhãn. Khi train thì bỏ các cặp này, khi đo
    thì giữ lại để kết quả phản ánh đúng thực tế."""
    samples, identical = [], 0
    for i, p in enumerate(pairs):
        a, b = encode(tok, p["code_before"], max_len), encode(tok, p["code_after"], max_len)
        if a == b:
            identical += 1
            if drop_identical:
                continue
        samples += [(a, 1, i), (b, 0, i)]
    return samples, identical


def collate(pad_id):
    def fn(batch):
        n = max(len(x[0]) for x in batch)
        ids = torch.tensor([x[0] + [pad_id] * (n - len(x[0])) for x in batch])
        mask = torch.tensor([[1] * len(x[0]) + [0] * (n - len(x[0])) for x in batch])
        return ids, mask, torch.tensor([x[1] for x in batch]), [x[2] for x in batch]
    return fn


# --------------------------------------------------------------------------- #
# Thước đo
# --------------------------------------------------------------------------- #
def roc_auc(scores, labels):
    """Xác suất một mẫu có lỗ hổng được chấm cao hơn một mẫu đã vá (hoà tính 0,5)."""
    order = sorted(range(len(scores)), key=lambda i: scores[i])
    ranks, i = [0.0] * len(scores), 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    pos = sum(labels)
    neg = len(labels) - pos
    if not pos or not neg:
        return 0.5
    return (sum(r for r, y in zip(ranks, labels) if y) - pos * (pos + 1) / 2) / (pos * neg)


def metrics(scores, labels, pair_ids, threshold=0.5):
    pred = [int(s >= threshold) for s in scores]
    tp = sum(p and y for p, y in zip(pred, labels))
    fp = sum(p and not y for p, y in zip(pred, labels))
    fn = sum((not p) and y for p, y in zip(pred, labels))
    tn = len(labels) - tp - fp - fn
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    by = {}
    for s, y, i in zip(scores, labels, pair_ids):
        by.setdefault(i, {})[y] = s
    both = [d for d in by.values() if len(d) == 2]
    # Trong một cặp, bản có lỗ hổng có được chấm cao hơn bản đã vá không (hoà tính 0,5; đoán bừa = 0,5)
    pair = sum(1.0 if d[1] > d[0] else 0.5 if d[1] == d[0] else 0.0 for d in both) / len(both) if both else 0.0
    return {"n": len(labels), "accuracy": (tp + tn) / len(labels), "precision": prec, "recall": rec,
            "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0, "roc_auc": roc_auc(scores, labels),
            "pair_accuracy": pair, "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def show(name, m):
    print(f"{name}: acc {m['accuracy']:.3f} · P {m['precision']:.3f} · R {m['recall']:.3f} · F1 {m['f1']:.3f} "
          f"· AUC {m['roc_auc']:.3f} · đúng theo cặp {m['pair_accuracy']:.3f}", flush=True)


@torch.no_grad()
def evaluate(model, samples, args, device, pad_id):
    model.eval()
    order = sorted(samples, key=lambda x: len(x[0]))  # gom mẫu cùng độ dài cho nhanh
    scores, labels, ids = [], [], []
    for inp, mask, y, pid in DataLoader(order, batch_size=args.batch_size * 2, collate_fn=collate(pad_id)):
        with torch.autocast(device, dtype=torch.float16, enabled=device == "cuda"):
            logits = model(input_ids=inp.to(device), attention_mask=mask.to(device)).logits
        scores += torch.softmax(logits.float(), -1)[:, 1].tolist()
        labels += y.tolist()
        ids += pid
    return metrics(scores, labels, ids)


# --------------------------------------------------------------------------- #
# Lệnh
# --------------------------------------------------------------------------- #
def pick_device(allow_cpu):
    if torch.cuda.is_available():
        g = torch.cuda.get_device_properties(0)
        print(f"[i] GPU: {g.name}, {g.total_memory / 2**30:.1f} GB · torch {torch.__version__}")
        return "cuda"
    why = "PyTorch đang cài là bản CPU" if torch.version.cuda is None else "PyTorch có CUDA nhưng không thấy GPU (kiểm tra nvidia-smi)"
    print(f"[!] Không dùng được GPU: {why} (torch {torch.__version__}).")
    if not allow_cpu:
        sys.exit("    Train thật trên CPU rất lâu nên dừng lại. Cài PyTorch bản CUDA: https://pytorch.org/get-started/locally\n"
                 "    Muốn chạy thử thì thêm --smoke; vẫn muốn dùng CPU thì thêm --allow-cpu.")
    return "cpu"


def train(args):
    if args.smoke:
        args.epochs, args.max_len, args.batch_size = 1, min(args.max_len, 128), min(args.batch_size, 4)
        args.out = args.out + "_smoke"
    random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = pick_device(args.allow_cpu or args.smoke)
    limit = 24 if args.smoke else None

    tok = AutoTokenizer.from_pretrained(args.base)
    model = AutoModelForSequenceClassification.from_pretrained(args.base, num_labels=2).to(device)
    tr, dropped = make_samples(load_pairs("train", args.data_dir, limit), tok, args.max_len, True)
    va, same = make_samples(load_pairs("valid", args.data_dir, limit), tok, args.max_len, False)
    print(f"[i] train {len(tr)} mẫu (bỏ {dropped} cặp giống nhau sau khi cắt {args.max_len} token) · "
          f"valid {len(va)} mẫu ({same} cặp giống nhau, vẫn giữ)")

    gen = torch.Generator().manual_seed(args.seed)
    dl = DataLoader(tr, batch_size=args.batch_size, shuffle=True, generator=gen, collate_fn=collate(tok.pad_token_id))
    per_epoch = (len(dl) + args.grad_accum - 1) // args.grad_accum
    total, warm = per_epoch * args.epochs, max(1, per_epoch * args.epochs // 10)
    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    sched = torch.optim.lr_scheduler.LambdaLR(
        opt, lambda s: (s + 1) / warm if s < warm else max(0.0, (total - s) / max(1, total - warm)))
    scaler = torch.amp.GradScaler(device, enabled=device == "cuda")

    best, bad, history = -1.0, 0, []
    for epoch in range(1, args.epochs + 1):
        model.train()
        t0, loss_sum, seen = time.time(), 0.0, 0
        for i, (inp, mask, y, _) in enumerate(dl, 1):
            # nhóm cuối epoch có thể ít batch hơn grad_accum
            group = min(args.grad_accum, len(dl) - (i - 1) // args.grad_accum * args.grad_accum)
            with torch.autocast(device, dtype=torch.float16, enabled=device == "cuda"):
                loss = model(input_ids=inp.to(device), attention_mask=mask.to(device), labels=y.to(device)).loss
            scaler.scale(loss / group).backward()
            loss_sum += loss.item() * len(y)
            seen += len(y)
            if i % args.grad_accum == 0 or i == len(dl):
                scaler.unscale_(opt)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                before = scaler.get_scale()
                scaler.step(opt)
                scaler.update()
                opt.zero_grad(set_to_none=True)
                if scaler.get_scale() >= before:  # bước bị bỏ qua do tràn số thì không giảm lr
                    sched.step()
            if i % 100 == 0:
                left = (time.time() - t0) / i * (len(dl) - i)
                print(f"    epoch {epoch} · {i}/{len(dl)} · loss {loss_sum / seen:.4f} · còn khoảng {left / 60:.1f} phút", flush=True)
        m = evaluate(model, va, args, device, tok.pad_token_id)
        history.append({"epoch": epoch, "train_loss": loss_sum / seen, "seconds": round(time.time() - t0), **m})
        print(f"[epoch {epoch}/{args.epochs}] loss {loss_sum / seen:.4f} · {time.time() - t0:.0f}s")
        show("    valid", m)
        if m["roc_auc"] > best:
            best, bad = m["roc_auc"], 0
            os.makedirs(args.out, exist_ok=True)
            model.save_pretrained(args.out)
            tok.save_pretrained(args.out)
            with open(os.path.join(args.out, "train_config.json"), "w", encoding="utf-8") as f:
                cfg = {k: v for k, v in vars(args).items() if k in ("base", "max_len", "epochs", "batch_size", "grad_accum", "lr", "seed", "smoke")}
                json.dump({**cfg, "best_epoch": epoch, "labels": {"0": "da_va", "1": "co_lo_hong"}, "history": history}, f, indent=2, ensure_ascii=False)
            print(f"    đã lưu model tốt nhất vào {args.out}")
        else:
            bad += 1
            if bad >= args.patience:
                print(f"    valid không tốt lên sau {bad} epoch, dừng sớm")
                break
    run_test(args, device, limit)


def load_model(path, device):
    if not os.path.isfile(os.path.join(path, "train_config.json")):
        sys.exit(f"[!] Chưa có model trong {path}. Chạy: python train_pairs.py train")
    with open(os.path.join(path, "train_config.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    return AutoModelForSequenceClassification.from_pretrained(path).to(device).eval(), AutoTokenizer.from_pretrained(path), cfg


def length_baseline(pairs):
    """Mốc chỉ dùng độ dài: hàm ngắn hơn = có lỗ hổng. Bản vá thường thêm code, nên mốc này
    'đúng theo cặp' rất cao (khoảng 0,76 trên test) dù không hiểu gì về lỗ hổng."""
    scores, labels, ids = [], [], []
    for i, p in enumerate(pairs):
        for code, y in ((p["code_before"], 1), (p["code_after"], 0)):
            scores.append(-len(code))
            labels.append(y)
            ids.append(i)
    return metrics(scores, labels, ids, threshold=float("-inf"))


def run_test(args, device, limit=None):
    model, tok, cfg = load_model(args.out, device)
    pairs = load_pairs("test", args.data_dir, limit)
    te, same = make_samples(pairs, tok, cfg["max_len"], False)
    m = evaluate(model, te, args, device, tok.pad_token_id)
    base = length_baseline(pairs)
    print(f"\n=== TẬP TEST ({len(te)} mẫu, {same} cặp giống nhau sau khi cắt) ===")
    show("CodeBERT", m)
    print(f"Mốc so sánh: luôn đoán có lỗ hổng -> F1 0.667 · AUC 0.500")
    print(f"             chỉ dựa vào độ dài   -> AUC {base['roc_auc']:.3f} · đúng theo cặp {base['pair_accuracy']:.3f}")
    print("[i] 'Đúng theo cặp' phải so với mốc độ dài, không phải 0,5: bản vá thường làm hàm dài ra.")
    if cfg.get("smoke"):
        print("[!] Đây là lần CHẠY THỬ trên vài chục mẫu, không dùng số này để báo cáo.")
    with open(os.path.join(args.out, "test_metrics.json"), "w", encoding="utf-8") as f:
        json.dump({**m, "identical_after_truncation": same, "smoke": bool(cfg.get("smoke")),
                   "length_baseline": {k: base[k] for k in ("roc_auc", "pair_accuracy")}}, f, indent=2)


def test(args):
    run_test(args, "cuda" if torch.cuda.is_available() else "cpu", None)


@torch.no_grad()
def predict(args):
    device = "cuda" if torch.cuda.is_available() else "cpu"
    model, tok, cfg = load_model(args.out, device)
    if args.file:
        with open(args.file, encoding="utf-8", errors="replace") as f:
            code = f.read()
        import ast
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
        lines = code.splitlines()
        chunks = [(f"{n.name} (dòng {n.lineno})", "\n".join(lines[n.lineno - 1: n.end_lineno]))
                  for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    else:
        chunks = [("code", args.code)]
    for name, src in chunks:
        ids = torch.tensor([encode(tok, src, cfg["max_len"])]).to(device)
        p = torch.softmax(model(input_ids=ids).logits, -1)[0, 1].item()
        print(f"{p:.3f}  {'CÓ THỂ CÓ LỖ HỔNG' if p >= 0.5 else 'không cảnh báo'}  {name}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("train", train), ("test", test), ("predict", predict)):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument("--out", default=OUT, help="thư mục model")
        if name != "predict":
            p.add_argument("--data-dir", default=DATA)
            p.add_argument("--batch-size", type=int, default=8)
        if name == "train":
            p.add_argument("--base", default=BASE_MODEL, help="model gốc (tên trên Hugging Face hoặc thư mục)")
            p.add_argument("--epochs", type=int, default=5)
            p.add_argument("--max-len", type=int, default=512, help="số token tối đa (CodeBERT: 512)")
            p.add_argument("--grad-accum", type=int, default=2, help="gộp N batch rồi mới cập nhật, để dùng batch nhỏ")
            p.add_argument("--lr", type=float, default=2e-5)
            p.add_argument("--patience", type=int, default=2, help="dừng nếu valid không tốt lên sau N epoch")
            p.add_argument("--seed", type=int, default=42)
            p.add_argument("--smoke", action="store_true", help="chạy thử vài chục mẫu, lưu vào thư mục *_smoke")
            p.add_argument("--allow-cpu", action="store_true")
        if name == "predict":
            g = p.add_mutually_exclusive_group(required=True)
            g.add_argument("--code")
            g.add_argument("--file")
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    main()
