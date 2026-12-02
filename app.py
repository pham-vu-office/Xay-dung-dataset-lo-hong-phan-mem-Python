"""
FastAPI backend for the CodeBERT vulnerability scanner.

Run (from the folder containing train_codebert.py and the trained model folder):
    pip install fastapi uvicorn torch transformers
    MODEL_DIR=codebert_vuln uvicorn app:app --host 127.0.0.1 --port 8000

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


@asynccontextmanager
async def lifespan(app: FastAPI):
    torch.set_grad_enabled(False)
    model, tok, records, device = load_for_inference(MODEL_DIR)
    state.update(model=model, tok=tok, records=records, device=device)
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
    score: float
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


def make_chunks(code: str, language: str):
    """Returns [(text, start_line0, end_line0, symbol)]."""
    lines = code.splitlines()
    chunks = []
    if language == "python":
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    seg = "\n".join(lines[node.lineno - 1 : node.end_lineno])
                    chunks.append((seg, node.lineno - 1, node.end_lineno - 1, node.name))
            # module-level statements that are not function/class definitions
            for node in tree.body:
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    seg = "\n".join(lines[node.lineno - 1 : node.end_lineno])
                    chunks.append((seg, node.lineno - 1, node.end_lineno - 1, None))
        except SyntaxError:
            chunks = []  # file is mid-edit and does not parse; fall back to windows
    if not chunks:
        chunks = _window_chunks(lines)
    return chunks[:MAX_CHUNKS]


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/health")
def health():
    return {"status": "ok", "model": MODEL_DIR, "records": len(state.get("records", []))}


@app.post("/analyze", response_model=AnalyzeResponse, dependencies=[Depends(check_key)])
def analyze(req: AnalyzeRequest):
    if len(req.code) > MAX_CODE_CHARS:
        raise HTTPException(status_code=413, detail="Document too large")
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