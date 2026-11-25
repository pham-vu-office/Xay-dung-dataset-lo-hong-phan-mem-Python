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
├── crawler/
│   ├── collect.py              # Bước 1: thu thập lỗ hổng PyPI từ OSV.dev
│   ├── extract_functions.py    # Bước 2: lấy code hàm trước/sau khi vá từ GitHub
│   ├── build_dataset.py        # Bước 3: làm sạch và chia train/valid/test
│   ├── stats.py                # Bước 4: thống kê và vẽ biểu đồ
│   ├── sample_review.py        # Bước 5: lấy mẫu để kiểm tra thủ công
│   └── requirements.txt
├── docs/
│   ├── statistics.md           # Bảng số liệu (tự sinh bởi stats.py)
│   ├── figures/                # Biểu đồ PNG cho báo cáo/slide
│   └── manual_review/sample.csv  # 100 cặp hàm để kiểm tra thủ công
├── data/
│   ├── dataset/                # ⭐ Bộ dữ liệu cuối: train/valid/test.jsonl.gz, index.csv
│   ├── osv_pypi.csv            # Danh sách lỗ hổng do crawler tạo (7.182 lỗ hổng)
│   ├── osv_pypi.jsonl          # Cùng nội dung, dạng JSON Lines
│   ├── functions.csv           # Cặp hàm trước/sau khi vá (bước 2)
│   ├── functions.jsonl         # Cùng nội dung, dạng JSON Lines
│   ├── data.csv                # Bộ dữ liệu cũ (2.631 CVE)
│   ├── codeblock/              # Đoạn code mẫu cho một số lỗ hổng
│   └── raw/                    # Bản dump OSV tải về (không commit)
├── codeBERT/                   # ⭐ Phần chính: model + API + extension
│   ├── train_pairs.py          # Train mới: phân loại có lỗ hổng / đã vá
│   ├── trainCodeBERT.py        # Train cũ: nhận diện từng lỗ hổng (API đang dùng)
│   ├── app.py                  # FastAPI server (/health, /analyze)
│   ├── requirements.txt
│   ├── data.csv                # Bản sao data/data.csv dùng khi train
│   ├── codebert_vuln/          # Model đã train (model.safetensors qua Git LFS)
│   └── vscodebert/             # Extension VS Code (TypeScript)
│       └── src/extension.ts
└── Diagram.png                 # Sơ đồ pipeline
```

## 2. Bộ dữ liệu

### 2.1. Bộ dữ liệu OSV (mới, tạo bằng script)

File: [`data/osv_pypi.csv`](data/osv_pypi.csv) và [`data/osv_pypi.jsonl`](data/osv_pypi.jsonl). Nguồn: [OSV.dev](https://osv.dev), gộp từ PyPA Advisory Database (`PYSEC-*`) và GitHub Advisory Database (`GHSA-*`).

Tạo lại bất cứ lúc nào (mất khoảng vài giây, tự tải bản dump ~38 MB):
```bash
pip install -r crawler/requirements.txt
python crawler/collect.py                 # toàn bộ
python crawler/collect.py --refresh       # tải dump mới nhất từ OSV
python crawler/collect.py --since 2020 --require-fix   # chỉ lỗ hổng từ 2020 có commit vá
```
| Tuỳ chọn | Ý nghĩa |
|---|---|
| `--since YYYY` | Chỉ giữ lỗ hổng công bố từ năm này |
| `--cve-only` | Chỉ giữ lỗ hổng có CVE ID |
| `--require-fix` | Chỉ giữ lỗ hổng có link commit vá trên GitHub |
| `--limit N` | Chỉ ghi N dòng (chạy thử) |
| `--refresh` | Tải lại bản dump |

Script làm gì:
1. Tải bản dump toàn bộ ecosystem PyPI của OSV về `data/raw/`.
2. Bỏ các bản ghi `MAL-*` (package độc hại, không phải lỗ hổng) và bản ghi đã bị rút lại (withdrawn).
3. Gộp các bản ghi cùng mô tả một lỗ hổng (PYSEC + GHSA + CVE) thành một dòng, theo trường `aliases`.
4. Tính điểm CVSS từ vector (ưu tiên v3.x, sau đó v4.0) và quy ra mức độ.
5. Gom link commit/PR vá lỗi trên GitHub từ `references` và từ khoảng `GIT` trong `affected`.

| Cột | Ý nghĩa | Ví dụ |
|---|---|---|
| `ID` | ID chính: CVE nếu có, không thì GHSA/PYSEC | `CVE-2012-3458` |
| `osv_ids` | Mọi ID của lỗ hổng này | `CVE-2012-3458 \| GHSA-39vm-p9mr-4r27 \| PYSEC-2012-1` |
| `package` | Tên package trên PyPI | `beaker` |
| `title`, `description` | Tiêu đề và mô tả | |
| `score`, `severity` | Điểm CVSS và mức độ | `5.3`, `medium` |
| `cvss_vector` | Vector CVSS gốc | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| `cwe` | Loại lỗi theo CWE | `CWE-326` |
| `affected_ranges` | Khoảng phiên bản bị ảnh hưởng | `beaker: 0 -> 1.6.5.post1` |
| `fixed_versions` | Phiên bản đã vá | `beaker==1.6.5.post1` |
| `published`, `modified` | Ngày công bố / cập nhật | `2012-09-15` |
| `repo` | Repo GitHub | `https://github.com/bbangert/beaker` |
| `fix_commits` | Commit vá lỗi | `https://github.com/bbangert/beaker/commit/91becae...` |
| `fix_prs` | Pull request vá lỗi | |

Trong file CSV, các cột nhiều giá trị được nối bằng ` | `. File JSONL giữ nguyên dạng list.

**Thống kê (dump OSV ngày 21/11/2026):**
- 7.182 lỗ hổng, 1.721 package; 95% có CVE ID, 94% có điểm CVSS, 90% có CWE.
- **4.467 lỗ hổng (62%) có link commit vá**, dùng cho bước 2 (lấy code trước/sau khi vá).
- Mức độ: Critical 897 · High 2.709 · Medium 2.955 · Low 465 · không rõ 156.
- CWE phổ biến nhất: CWE-22 (path traversal), CWE-79 (XSS), CWE-400 (cạn tài nguyên), CWE-20, CWE-200, CWE-94 (code injection), CWE-918 (SSRF), CWE-502 (deserialization).

### 2.2. Code của hàm trước và sau khi vá

File: [`data/functions.csv`](data/functions.csv) và [`data/functions.jsonl`](data/functions.jsonl). Mỗi dòng là **một hàm bị commit vá lỗi sửa đổi**: `code_before` là phiên bản có lỗ hổng, `code_after` là phiên bản đã vá.

Chạy (cần chạy `collect.py` trước; chỉ dùng thư viện chuẩn, **không cần GitHub token**):
```bash
python crawler/extract_functions.py --limit 50     # chạy thử 50 lỗ hổng (~30 giây)
python crawler/extract_functions.py --workers 8    # toàn bộ (~30–40 phút lần đầu)
```
| Tuỳ chọn | Mặc định | Ý nghĩa |
|---|---|---|
| `--limit N` | | Chỉ xử lý N lỗ hổng |
| `--since YYYY` | | Chỉ lỗ hổng công bố từ năm này |
| `--max-commits` | 5 | Số commit vá tối đa cho mỗi lỗ hổng |
| `--workers` | 6 | Số luồng tải song song |

Script làm gì:
1. Với mỗi commit vá, tải `https://github.com/<owner>/<repo>/commit/<sha>.diff`. Dùng `.diff` thay vì `.patch` vì với merge commit, `.patch` là chuỗi nhiều patch con sửa cùng một file.
2. Với mỗi file `.py` bị sửa, bỏ qua test/docs/examples/scripts/`setup.py`. Tải file **sau khi vá** từ `raw.githubusercontent.com`, rồi dựng lại file **trước khi vá** bằng cách áp ngược diff (đã kiểm chứng giống hệt file thật ở commit cha).
3. Phân tích cả hai phiên bản bằng `ast`, lấy các hàm/method có dòng bị sửa và ghép cặp theo tên đầy đủ (vd. `InlineState.copy`). Bỏ các hàm chỉ đổi khoảng trắng/comment và hàm dài hơn 400 dòng.

Code tải về **chỉ được phân tích cú pháp, không bao giờ được chạy**. Mọi thứ tải về được lưu đệm trong `data/raw/github/`, nên chạy lại sẽ không tải lại.

| Cột | Ý nghĩa |
|---|---|
| `ID`, `package`, `cwe`, `score`, `severity` | Thông tin lỗ hổng (lấy từ `osv_pypi`) |
| `repo`, `commit`, `file` | Vị trí commit vá |
| `function` | Tên hàm, có tên class nếu là method |
| `change` | `modified` (có cả trước và sau), `added` (hàm mới thêm khi vá), `removed` (hàm bị xoá) |
| `lines_before`, `lines_after` | Số dòng |
| `code_before`, `code_after` | Code của hàm |

**Thống kê lần chạy đầy đủ (21/11/2026, 19,5 phút):**
- **31.071 hàm** từ **3.315/4.467** lỗ hổng có commit vá (74%), thuộc 963 package / 903 repo.
- Theo loại thay đổi: `modified` 19.760 · `added` 10.275 · `removed` 1.036. Hàm `modified` dài trung vị 27 dòng.
- CWE phổ biến nhất (trên hàm `modified`): CWE-639 (IDOR), CWE-22 (path traversal), CWE-94 (code injection), CWE-918 (SSRF), CWE-89 (SQL injection), CWE-400, CWE-200, CWE-79.
- Bị loại: 7.776 file test/docs, 164 hàm quá dài, 155 file không phân tích được (thường là Python 2), 61 commit không còn trên GitHub, 28 file diff không khớp.

> ⚠️ Hai file này nặng ~190 MB nên **không được commit** (đã có trong `.gitignore`). Chạy lại script để tạo; nếu đã có cache trong `data/raw/github/` thì chỉ mất vài giây.
>
> Dữ liệu **chưa làm sạch**: có 4.475 cặp trùng nhau (một commit vá cho nhiều CVE) và vài commit refactor lớn sinh ra hàng nghìn hàm (vd. `GHSA-5r2p-pjr8-7fh7`: 2.331 hàm). Đây là việc của bước làm sạch.

### 2.3. Bộ dữ liệu cuối: cặp hàm đã làm sạch (`data/dataset/`)

Đây là **sản phẩm chính** của đồ án: **8.421 cặp hàm** từ **3.002 lỗ hổng**, chia theo lỗ hổng thành train/valid/test (80/10/10).

| File | Nội dung |
|---|---|
| `train.jsonl.gz` / `valid.jsonl.gz` / `test.jsonl.gz` | 6.739 / 844 / 838 cặp, mỗi dòng có `code_before`, `code_after` và thông tin lỗ hổng |
| `index.csv` | Mọi cặp nhưng không có code, mở bằng Excel để lọc theo CWE, package, split |
| `cleaning_report.json` | Số dòng còn lại sau từng bước làm sạch |

Tạo lại (cần `data/functions.jsonl` từ bước 2):
```bash
python crawler/build_dataset.py                          # mặc định: bỏ commit sửa > 20 hàm, seed 42
python crawler/build_dataset.py --max-funcs-per-commit 30
```

Các bước làm sạch, xem số liệu chi tiết trong [`docs/statistics.md`](docs/statistics.md):
1. Chỉ giữ hàm có cả bản trước và sau khi vá (31.071 → 19.760)
2. Bỏ commit sửa hơn 20 hàm, tức 5% commit lớn nhất, thường là refactor đi kèm bản vá (→ 12.171)
3. Bỏ migrations, vendor, code sinh tự động (→ 12.154)
4. Bỏ code test (→ 12.059)
5. Bỏ hàm ≤ 2 dòng (→ 11.860)
6. Bỏ cặp chỉ khác khoảng trắng (→ 11.847)
7. Bỏ cặp trùng code trước khi vá, gộp ID liên quan vào `all_ids` (→ 8.954)
8. Bỏ cặp mâu thuẫn nhãn: code "trước" của cặp này là code "sau" của cặp khác (→ **8.421**)

Chia tập theo nhóm: các lỗ hổng dùng chung commit vá, và các phiên bản của cùng một hàm, luôn nằm cùng tập. Đã kiểm tra ba tập không chung hàm nào (repo + file + tên), train và test không chung đoạn code nào. (Bản trước 25/11/2026 có 35 hàm nằm ở cả train lẫn test.)

Đọc dữ liệu trong Python:
```python
import gzip, json
train = [json.loads(l) for l in gzip.open("data/dataset/train.jsonl.gz", "rt", encoding="utf-8")]
# Mỗi cặp cho 2 mẫu: (code_before, nhãn 1 = có lỗ hổng), (code_after, nhãn 0 = đã vá)
samples = [(p["code_before"], 1) for p in train] + [(p["code_after"], 0) for p in train]
```

### 2.4. Thống kê, biểu đồ và kiểm tra thủ công

```bash
pip install -r crawler/requirements.txt
python crawler/stats.py            # ghi docs/statistics.md và docs/figures/*.png
python crawler/sample_review.py --score   # tính tỉ lệ nhãn đúng sau khi điền file mẫu
```

**Kiểm tra thủ công** ([`docs/manual_review/sample.csv`](docs/manual_review/sample.csv)): 100 cặp chọn ngẫu nhiên (seed 2026), mỗi cặp có diff, link commit và link advisory. Mở bằng Excel hoặc Google Sheets, điền cột `lien_quan` = `Co` / `Khong` / `Khong_chac`: thay đổi trong hàm này có thật sự là bản vá lỗ hổng không? Sau đó chạy `--score` để ra tỉ lệ nhãn đúng kèm khoảng tin cậy 95%, đưa con số này vào báo cáo.

![CWE phổ biến](docs/figures/3_top_cwe.png)

### 2.5. Bộ dữ liệu cũ

File: [`data/data.csv`](data/data.csv). Mã hoá UTF-8, phân cách bằng dấu phẩy. Model hiện tại **không** được train từ file này mà từ 5 lỗ hổng mẫu, trước khi file này được đưa lên.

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
- Không có script tạo ra file này. 1.592/2.631 CVE có trong bộ OSV ở trên; phần còn lại chủ yếu là ứng dụng không phát hành trên PyPI.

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
4. Dòng `def f` bị gạch chân; rê chuột vào để xem mô tả và điểm CVSS. Thanh trạng thái hiện *2 potential vulnerabilities*: model hiện tại báo nhầm cả dòng `import heapq`.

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

### 5.1. Cách mới: phân loại có lỗ hổng / đã vá (`train_pairs.py`)

Dùng `data/dataset/`. Cần GPU NVIDIA và **PyTorch bản CUDA** ([lệnh cài](https://pytorch.org/get-started/locally)). Script tự dừng nếu không thấy GPU.
```bash
cd codeBERT
python train_pairs.py train --smoke                          # chạy thử vài chục mẫu, dùng được CPU
python train_pairs.py train                                  # train thật
python train_pairs.py train --batch-size 4 --grad-accum 4    # GPU 4 GB, hoặc khi báo out of memory
python train_pairs.py predict --file duong_dan/file.py
```
| Tham số | Mặc định |
|---|---|
| `--epochs` | 5 (dừng sớm nếu valid không tốt lên sau 2 epoch) |
| `--max-len` | 512 |
| `--batch-size`, `--grad-accum` | 8, 2 |
| `--lr` | 2e-5 |

- Kết quả nằm trong `codebert_pairs/`: model, `train_config.json` (lịch sử từng epoch), `test_metrics.json`.
- Chọn epoch theo ROC-AUC trên valid, chỉ đo test một lần. Đừng chỉ nhìn F1: luôn đoán "có lỗ hổng" đã được 0,667.
- "Đúng theo cặp" là tỉ lệ bản có lỗ hổng được chấm cao hơn bản đã vá; đoán bừa được 0,5.
- **Nên giữ 512 token.** Ở 256 token, 2.009/6.739 cặp train (30%) giống hệt nhau vì phần khác bị cắt; ở 512 còn 1.051 cặp (16%). Khi train các cặp này bị bỏ, khi đo thì giữ.
- Mới chạy thử với vài chục mẫu trên CPU, **chưa train thật** nên chưa có kết quả. API và extension chưa dùng model này.

### 5.2. Cách cũ: nhận diện từng lỗ hổng (`trainCodeBERT.py`)

Model trong `codebert_vuln/` là theo cách này và **chỉ học 5 lỗ hổng mẫu**. API và extension đang dùng model này.
```bash
cd codeBERT
python trainCodeBERT.py train --csv data.csv --code-dir ../data/codeblock --out codebert_vuln
```
Không nên train cách này trên 2.631 dòng: mỗi dòng là một lớp, 1.057 dòng có code trống, không có nhãn an toàn và không có tập test. Lệnh trên **ghi đè** model đang dùng.

## 6. Quy trình làm việc với Git

- Mỗi người làm trên nhánh riêng (`phamvu` / `hungphong`), test chéo code của nhau rồi mới merge vào `main`.
- Không commit file tự sinh: `node_modules/`, `__pycache__/`, `out/`, `.venv/`, `.env`. Các mục này đã có trong [`.gitignore`](.gitignore).
- Model `*.safetensors` được quản lý bằng **Git LFS** (xem [`.gitattributes`](.gitattributes)). Đừng commit model qua git thường.
- Sau khi pull code mới của extension, chạy lại `npm install` nếu `package.json` thay đổi.

## 7. Tiến độ

| Hạng mục | Trạng thái |
|---|---|
| Thu thập danh sách lỗ hổng | 🟢 Xong: `crawler/collect.py`, 7.182 lỗ hổng từ OSV |
| Lấy code trước/sau commit vá | 🟢 Xong: `crawler/extract_functions.py` |
| Gán CWE | 🟢 Có sẵn từ GHSA cho 90% lỗ hổng |
| Làm sạch, chia train/valid/test | 🟢 Xong: `crawler/build_dataset.py`, 8.421 cặp hàm |
| Rà soát nhãn 100 mẫu | 🟡 AI đã rà soát: 70 đúng, 16 sai, 14 chưa chắc; chờ người xác nhận |
| Thống kê bộ dữ liệu | 🟢 Xong: `crawler/stats.py`, 6 biểu đồ |
| So sánh với Bandit/Semgrep | 🔴 Chưa làm |
| Model CodeBERT + script train | 🟡 Đã có `train_pairs.py`, chưa train thật trên `data/dataset/` |
| FastAPI | 🟢 Xong |
| Extension VS Code | 🟢 Xong |

## Thành viên

| Họ tên | MSSV |
|---|---|
| Phạm Vũ | 24522040 |
| Nguyễn Hùng Phong | 24521339 |

**Giảng viên hướng dẫn:** PGS. TS. Nguyễn Tấn Cầm
