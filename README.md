# Xây dựng bộ dữ liệu lỗ hổng phần mềm Python

Đồ án môn **IE105 – Nhập môn Bảo đảm và An ninh thông tin** (lớp IE105.R11, Trường ĐH Công nghệ Thông tin – ĐHQG TP.HCM).

Nhóm xây dựng một bộ dữ liệu CVE của các thư viện Python, dùng nó để fine-tune **CodeBERT**, rồi đưa model vào một **extension VS Code**. Extension cảnh báo ngay trong editor khi đoạn code giống một lỗ hổng đã biết.

![Pipeline](Diagram.png)

## Mục lục
1. [Cấu trúc thư mục](#1-cấu-trúc-thư-mục)
2. [Bộ dữ liệu](#2-bộ-dữ-liệu)
3. [Cài đặt](#3-cài-đặt)
4. [Chạy và kiểm thử](#4-chạy-và-kiểm-thử)
5. [Train lại model](#5-train-lại-model)
6. [Quy trình làm việc với Git](#6-quy-trình-làm-việc-với-git)
7. [Tiến độ](#7-tiến-độ)

---

## 1. Cấu trúc thư mục

```
├── data/
│   ├── data.csv                # Bộ dữ liệu chính (2.631 CVE)
│   └── codeblock/              # Đoạn code mẫu cho một số lỗ hổng
├── codeBERT/                   # ⭐ Phần chính: model + API + extension
│   ├── trainCodeBERT.py        # Script train và predict
│   ├── app.py                  # FastAPI server (/health, /analyze)
│   ├── requirements.txt
│   ├── data.csv                # Bản sao data/data.csv dùng khi train
│   ├── codebert_vuln/          # Model đã train (model.safetensors qua Git LFS)
│   └── vscodebert/             # Extension VS Code (TypeScript)
│       └── src/extension.ts
├── Diagram.png                 # Sơ đồ pipeline
├── fastAPI-project/            # (cũ) ví dụ FastAPI ban đầu, không còn dùng
├── model/                      # (cũ) thử load CodeBERT, không còn dùng
└── vscode-extension-phat-hien-lo-hong-phan-mem-python/   # (cũ) template extension, không còn dùng
```

> Các thư mục đánh dấu **(cũ)** là bản thử nghiệm ban đầu. Code đang dùng nằm hết trong `codeBERT/`.

## 2. Bộ dữ liệu

File: [`data/data.csv`](data/data.csv). Mã hoá UTF-8, phân cách bằng dấu phẩy.

| Cột | Ý nghĩa | Ví dụ |
|---|---|---|
| `ID` | Mã CVE | `CVE-2026-128066` |
| `Title` | Tên package và tóm tắt lỗ hổng | `Pillow: Memory DoS in TIFF and EXIF IFD parsing…` |
| `Score` | Điểm CVSS và mức độ | `8.7 High` |
| `Description` | Mô tả chi tiết | `Pillow is a Python imaging library…` |
| `CodeSnippet` | Hàm/biến liên quan, hoặc tên file trong `data/codeblock/` | `ImageFileDirectory_v2.load()` |

**Thống kê hiện tại:**
- 2.631 CVE (không trùng), thuộc 436 thư viện/dự án, công bố từ 2002 đến 2026 (49% trong năm 2026).
- Mức độ: Critical 461 · High 1.135 · Medium 880 · Low 144 · thiếu/không điểm 11.

**Hạn chế đã biết:**
- 1.057 dòng (40%) để trống cột `CodeSnippet`. Các dòng còn lại chỉ có tên hàm/biến, chưa có code thật.
- Chưa có cột CWE, tên package riêng, phiên bản bị ảnh hưởng, commit vá.
- Chưa có script thu thập tái lập được.

## 3. Cài đặt

**Yêu cầu:** Python ≥ 3.11, Node.js ≥ 18, VS Code ≥ 1.85, [Git LFS](https://git-lfs.com).

### 3.1. Clone repo (cần Git LFS để tải model ~500 MB)
```bash
git lfs install
git clone https://github.com/pham-vu-office/Xay-dung-dataset-lo-hong-phan-mem-Python.git
cd Xay-dung-dataset-lo-hong-phan-mem-Python
```
Nếu đã clone mà chưa có LFS: chạy `git lfs pull`. Kiểm tra `codeBERT/codebert_vuln/model.safetensors` phải nặng khoảng 498 MB, không phải file text vài dòng.

### 3.2. Môi trường Python
```bash
cd codeBERT
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```
Máy không có GPU có thể cài bản torch nhẹ hơn:
`pip install torch --index-url https://download.pytorch.org/whl/cpu`

### 3.3. Extension VS Code
```bash
cd codeBERT/vscodebert
npm install
```

## 4. Chạy và kiểm thử

### 4.1. Chạy API
Trong thư mục `codeBERT/` (đã kích hoạt venv):
```bash
uvicorn app:app --host 127.0.0.1 --port 8000
```
- Mở http://127.0.0.1:8000/docs để thử API trên trình duyệt.
- `GET /health` trả về trạng thái và số lỗ hổng model đã học.
- `POST /analyze` nhận code và trả về danh sách cảnh báo:

```json
{
  "code": "import heapq\ndef f(h, x):\n    return heapq.heappushpop(h, x)\n",
  "language": "python",
  "min_confidence": 0.6
}
```
Kết quả đúng: có một finding với `"id": "3"` (use-after-free trong `heappushpop`).

Biến môi trường tuỳ chọn:
| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `MODEL_DIR` | `codebert_vuln` | Thư mục model |
| `API_KEY` | (trống) | Nếu đặt, client phải gửi header `X-API-Key` |

### 4.2. Chạy extension
1. Giữ server ở bước 4.1 đang chạy.
2. Mở **riêng thư mục** `codeBERT/vscodebert` bằng VS Code, nhấn **F5**. Một cửa sổ *Extension Development Host* sẽ mở ra.
3. Trong cửa sổ đó, tạo file `.py`, dán đoạn code ở trên rồi **Ctrl+S**.
4. Dòng `def f` bị gạch chân; rê chuột vào để xem mô tả và điểm CVSS. Thanh trạng thái hiện *1 potential vulnerability*.

Lệnh trong Command Palette (Ctrl+Shift+P):
- `Vulnerability Scanner: Scan Current File`
- `Vulnerability Scanner: Clear Findings`

Cài đặt (Settings → tìm `vulnScanner`):
| Setting | Mặc định | Ý nghĩa |
|---|---|---|
| `vulnScanner.serverUrl` | `http://127.0.0.1:8000` | Địa chỉ API |
| `vulnScanner.minConfidence` | `0.6` | Ngưỡng độ tin cậy để báo |
| `vulnScanner.scanOn` | `save` | `save` / `type` / `manual` |
| `vulnScanner.apiKey` | (trống) | Gửi kèm nếu server đặt `API_KEY` |

Thanh trạng thái báo **Scanner offline** nghĩa là server chưa chạy hoặc sai `serverUrl`.

### 4.3. Thử model không qua API
```bash
python trainCodeBERT.py predict --model codebert_vuln --code "heapq.heappushpop(h, x)"
python trainCodeBERT.py predict --model codebert_vuln --file duong_dan/file.py
```

## 5. Train lại model

```bash
cd codeBERT
python trainCodeBERT.py train --csv data.csv --code-dir ../data/codeblock --out codebert_vuln
```
| Tham số | Mặc định |
|---|---|
| `--epochs` | 30 |
| `--batch-size` | 8 |
| `--lr` | 3e-5 |

Lưu ý:
- Model trong repo hiện **mới học 5 lỗ hổng mẫu**, chưa train trên bộ 2.631 CVE.
- Train toàn bộ dataset nên dùng GPU (Google Colab/Kaggle); CPU sẽ rất lâu.
- Nhớ cập nhật `codeBERT/data.csv` cho giống `data/data.csv` trước khi train.
- Tên file trong cột `CodeSnippet` phải trùng tên file thật trong `--code-dir`, nếu không script chỉ học chuỗi tên file.

## 6. Quy trình làm việc với Git

- Mỗi người làm trên nhánh riêng (`phamvu` / `hungphong`), test chéo code của nhau rồi mới merge vào `main`.
- Không commit file tự sinh: `node_modules/`, `__pycache__/`, `out/`, `.venv/`, `.env`. Các mục này đã có trong [`.gitignore`](.gitignore).
- Model `*.safetensors` được quản lý bằng **Git LFS** (xem [`.gitattributes`](.gitattributes)). Đừng commit model qua git thường.
- Sau khi pull code mới của extension, chạy lại `npm install` nếu `package.json` thay đổi.

## 7. Tiến độ

| Hạng mục | Trạng thái |
|---|---|
| Thu thập danh sách CVE (2.631 dòng) | 🟡 Có dữ liệu, chưa có script tái lập |
| Lấy code trước/sau commit vá | 🔴 Chưa làm |
| Làm sạch, gán CWE, kiểm tra thủ công | 🔴 Chưa làm |
| Thống kê bộ dữ liệu | 🟡 Sơ bộ |
| Model CodeBERT + script train | 🟢 Xong (cần train lại với dữ liệu mới) |
| FastAPI | 🟢 Xong |
| Extension VS Code | 🟢 Xong |

## Thành viên

| Họ tên | MSSV |
|---|---|
| Phạm Vũ | 24522040 |
| Nguyễn Hùng Phong | 24521339 |

**Giảng viên hướng dẫn:** PGS. TS. Nguyễn Tấn Cầm
