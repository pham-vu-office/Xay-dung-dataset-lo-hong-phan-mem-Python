"""
FastAPI backend for the CodeBERT vulnerability scanner.

Run (from the repo root):
    pip install fastapi uvicorn torch transformers
    MODEL_DIR=codebert_vuln uvicorn app:app --host 127.0.0.1 --port 8000     # model cũ (trainCodeBERT.py)
    MODEL_DIR=codebert_pairs uvicorn app:app --host 127.0.0.1 --port 8000    # model mới (train_pairs.py)
    (PowerShell: $env:MODEL_DIR="codebert_pairs"; uvicorn app:app --host 127.0.0.1 --port 8000)

The model type is detected automatically: a folder with train_config.json is a pairs model
(vulnerable / fixed), otherwise it is the old per-CVE model.

Endpoints:
    GET  /health
    POST /analyze   {"code": "...", "language": "python", "min_confidence": 0.6}
"""
import ast
import os
from contextlib import asynccontextmanager
from typing import List, Optional

import torch
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from trainCodeBERT import load_for_inference, predict_code

MODEL_DIR = os.environ.get("MODEL_DIR", "codebert_vuln")
API_KEY = os.environ.get("API_KEY")  # optional; if set, clients must send X-API-Key
MAX_CODE_CHARS = 500_000
MAX_CHUNKS = 200  # cap work per request so a huge file cannot hang the server

state = {}


def is_pairs_model(model_dir: str) -> bool:
    return os.path.isfile(os.path.join(model_dir, "train_config.json"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    torch.set_grad_enabled(False)
    if is_pairs_model(MODEL_DIR):
        from train_pairs import load_model

        device = "cuda" if torch.cuda.is_available() else "cpu"
        model, tok, cfg = load_model(MODEL_DIR, device)
        state.update(kind="pairs", model=model, tok=tok, cfg=cfg, device=device, records=[])
    else:
        model, tok, records, device = load_for_inference(MODEL_DIR)
        state.update(kind="cve", model=model, tok=tok, records=records, device=device)
    yield
    state.clear()


app = FastAPI(title="CodeBERT Vulnerability Scanner", lifespan=lifespan)


def check_key(x_api_key: Optional[str] = Header(default=None)):
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
class AnalyzeRequest(BaseModel):
    code: str = Field(..., description="Full text of the document")
    language: str = "python"
    min_confidence: float = Field(0.6, ge=0.0, le=1.0)


class Finding(BaseModel):
    id: str
    title: str
    score: Optional[float] = None  # điểm CVSS; model mới không dự đoán nên để trống
    severity: str
    description: str
    confidence: float
    start_line: int  # 0-based, inclusive
    end_line: int  # 0-based, inclusive
    symbol: Optional[str] = None


class AnalyzeResponse(BaseModel):
    findings: List[Finding]
    chunks_scanned: int


# --------------------------------------------------------------------------- #
# Chunking: the model matches function-sized pieces of code, not whole files
# --------------------------------------------------------------------------- #
def _window_chunks(lines, size=20, stride=10):
    chunks = []
    for start in range(0, max(1, len(lines)), stride):
        end = min(len(lines), start + size)
        text = "\n".join(lines[start:end])
        if text.strip():
            chunks.append((text, start, end - 1, None))
        if end >= len(lines):
            break
    return chunks


def make_chunks(code: str, language: str, functions_only: bool = False):
    """Returns [(text, start_line0, end_line0, symbol)].
    functions_only: the pairs model was trained on whole functions only, so module-level
    statements (e.g. `import heapq`) and line windows would be inputs it has never seen."""
    lines = code.splitlines()
    chunks = []
    if language == "python":
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # dữ liệu train của model mới gồm cả decorator; model cũ giữ nguyên như trước
                    start = min([d.lineno for d in node.decorator_list] + [node.lineno]) if functions_only else node.lineno
                    seg = "\n".join(lines[start - 1 : node.end_lineno])
                    chunks.append((seg, node.lineno - 1, node.end_lineno - 1, node.name))
            if not functions_only:
                # module-level statements that are not function/class definitions
                for node in tree.body:
                    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        seg = "\n".join(lines[node.lineno - 1 : node.end_lineno])
                        chunks.append((seg, node.lineno - 1, node.end_lineno - 1, None))
        except SyntaxError:
            chunks = []  # file is mid-edit and does not parse; fall back to windows
            if functions_only:
                return []
    if not chunks and not functions_only:
        chunks = _window_chunks(lines)
    return chunks[:MAX_CHUNKS]


def predict_pairs(texts: List[str]) -> List[float]:
    """Xác suất 'có lỗ hổng' cho từng hàm (model mới)."""
    from train_pairs import encode

    tok, model, device = state["tok"], state["model"], state["device"]
    ids = [encode(tok, t, state["cfg"]["max_len"]) for t in texts]
    probs: List[float] = []
    for b in range(0, len(ids), 16):
        batch = ids[b : b + 16]
        n = max(len(x) for x in batch)
        inp = torch.tensor([x + [tok.pad_token_id] * (n - len(x)) for x in batch], device=device)
        mask = torch.tensor([[1] * len(x) + [0] * (n - len(x)) for x in batch], device=device)
        logits = model(input_ids=inp, attention_mask=mask).logits
        probs += torch.softmax(logits.float(), -1)[:, 1].tolist()
    return probs


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/health")
def health():
    return {"status": "ok", "model": MODEL_DIR, "kind": state.get("kind"), "records": len(state.get("records", []))}


@app.post("/analyze", response_model=AnalyzeResponse, dependencies=[Depends(check_key)])
def analyze(req: AnalyzeRequest):
    if len(req.code) > MAX_CODE_CHARS:
        raise HTTPException(status_code=413, detail="Document too large")
    if state["kind"] == "pairs":
        chunks = make_chunks(req.code, req.language, functions_only=True)
        probs = predict_pairs([c[0] for c in chunks]) if chunks else []
        found = [
            Finding(
                id="CODEBERT-PAIRS",
                title="Có thể có lỗ hổng",
                severity="unknown",
                description="Model phân loại có lỗ hổng / đã vá cho rằng hàm này giống code trước khi vá. "
                "Model không cho biết CVE hay loại lỗi; cần người kiểm tra lại.",
                confidence=round(p, 3),
                start_line=start,
                end_line=end,
                symbol=symbol,
            )
            for (text, start, end, symbol), p in zip(chunks, probs)
            if p >= req.min_confidence
        ]
        return AnalyzeResponse(findings=found, chunks_scanned=len(chunks))
    chunks = make_chunks(req.code, req.language)
    findings: List[Finding] = []
    for text, start, end, symbol in chunks:
        res = predict_code(text, state["model"], state["tok"], state["records"], state["device"])
        if res["confidence"] < req.min_confidence:
            continue
        findings.append(
            Finding(
                id=res["id"],
                title=res["title"],
                score=res["score"],
                severity=res["severity"],
                description=res["description"],
                confidence=res["confidence"],
                start_line=start,
                end_line=end,
                symbol=symbol,
            )
        )
    return AnalyzeResponse(findings=findings, chunks_scanned=len(chunks))