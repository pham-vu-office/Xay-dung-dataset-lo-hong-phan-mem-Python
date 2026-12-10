# Xây dựng bộ dữ liệu lỗ hổng phần mềm Python

Đồ án môn **IE105 – Nhập môn Bảo đảm và An ninh thông tin** (lớp IE105.R11, Trường ĐH Công nghệ Thông tin – ĐHQG TP.HCM).

Nhóm xây dựng bộ dữ liệu gồm **2.631 CVE liên quan đến Python**, dùng nó để fine-tune **CodeBERT**, rồi đưa mô hình vào một **extension VS Code**. Khi lập trình viên viết code giống một lỗ hổng đã biết, extension gạch chân hàm đó và hiện mã CVE, điểm CVSS, mô tả.

![Quy trình](docs/figures/quy_trinh.png)

![Extension cảnh báo trong VS Code](docs/figures/extension_hover.png)

## 1. Cấu trúc thư mục

```
├── data.csv                  # Bộ dữ liệu chính: 2.631 CVE, dùng để train
├── trainCodeBERT.py          # Train và dự đoán
├── codebert_vuln/            # Mô hình đã train (model.safetensors tải qua Git LFS)
├── app.py                    # Server FastAPI: /health, /analyze
├── vscodebert/               # Extension VS Code (TypeScript), có sẵn file cài .vsix
├── demo/demo_cve.py          # File mẫu để thử extension
│
├── enrich_data.py            # Bổ sung thư viện, CWE, bản vá cho data.csv từ OSV
├── stats.py                  # Thống kê và vẽ biểu đồ
├── evaluate.py               # Đánh giá mô hình
│
├── data/
│   ├── data_enriched.csv     # data.csv + 5 cột bổ sung từ OSV
│   ├── osv_pypi.csv, .jsonl  # 7.182 lỗ hổng của thư viện PyPI, lấy từ OSV
│   └── dataset/              # 8.518 cặp hàm trước và sau khi vá, lấy từ commit trên GitHub
└── docs/
    ├── figures/              # Hình và biểu đồ cho báo cáo
    └── results/              # Số liệu do stats.py và evaluate.py ghi ra
```

## 2. Bộ dữ liệu

### 2.1. `data.csv`

Các CVE được tìm trên OpenCVE với từ khóa `python`. Cột `CodeSnippet` được trích từ tiêu đề và mô tả bằng mô hình ngôn ngữ Claude. Cả 1.574 tên trích ra đều có trong tiêu đề hoặc mô tả của chính CVE đó.

| Cột | Ý nghĩa | Ví dụ |
|---|---|---|
| `ID` | Mã CVE | `CVE-2024-4030` |
| `Title` | Tiêu đề lỗ hổng | `tempfile.mkdtemp() may be readable and writeable by all users on Windows` |
| `Score` | Điểm CVSS và mức độ | `7.1 High` |
| `Description` | Mô tả chi tiết | `On Windows a directory returned by tempfile.mkdtemp()…` |
| `CodeSnippet` | Tên hàm, lớp, module hoặc tham số liên quan | `tempfile.mkdtemp()` |

- 2.631 CVE không trùng, từ năm 2002 đến 2026, trong đó 1.301 CVE (49%) có mã năm 2026.
- Mức độ: Critical 461, High 1.135, Medium 880, Low 144, không có điểm hoặc 0 điểm: 11.
- 1.574 CVE có `CodeSnippet`. 1.057 CVE còn lại để trống vì mô tả không nêu tên cụ thể.

### 2.2. `data/data_enriched.csv`

Chạy `python enrich_data.py` để nối `data.csv` với dữ liệu OSV theo mã CVE. 1.592 CVE (60,5%) có trong OSV và được thêm các cột `Package`, `CWE`, `FixedVersion`, `FixCommit`, `OsvScore`. Trong 1.557 CVE có điểm ở cả hai nguồn, 88,8% có cùng mức độ nghiêm trọng.

### 2.3. `data/dataset/`

Các cặp hàm thật trước và sau khi vá, dùng để đánh giá mô hình. Đọc bằng Python:

```python
import gzip, json
test = [json.loads(line) for line in gzip.open("data/dataset/test.jsonl.gz", "rt", encoding="utf-8")]
print(test[0]["ID"], test[0]["code_before"], test[0]["code_after"])
```

Các script tạo ra `osv_pypi` và `dataset` nằm ở [thư mục `crawler` trong commit 45d174f](https://github.com/pham-vu-office/Xay-dung-dataset-lo-hong-phan-mem-Python/tree/45d174f/crawler).

## 3. Cài đặt và chạy

Yêu cầu: Python 3.10 trở lên, VS Code 1.85 trở lên, [Git LFS](https://git-lfs.com).

```bash
git lfs install
git clone https://github.com/pham-vu-office/Xay-dung-dataset-lo-hong-phan-mem-Python.git
cd Xay-dung-dataset-lo-hong-phan-mem-Python
pip install -r requirements.txt
```

Kiểm tra `codebert_vuln/model.safetensors` nặng khoảng 498 MB. Nếu chỉ vài trăm byte thì chạy `git lfs pull`.

**Bước 1. Chạy server**, giữ cửa sổ này mở:

```bash
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Mở http://127.0.0.1:8000/health, thấy `"records": 2624` là được. Thử API trên trình duyệt tại http://127.0.0.1:8000/docs.

**Bước 2. Cài extension** (chạy ở thư mục gốc của repo, cửa sổ khác):

```bash
code --install-extension vscodebert/codebert-vuln-scanner-0.1.0.vsix
```

**Bước 3.** Mở `demo/demo_cve.py` bằng VS Code. Extension quét khi mở và khi lưu file. Kết quả đúng là thanh trạng thái hiện *4 potential vulnerabilities*.

Nếu thanh trạng thái báo *Scanner offline* thì server ở bước 1 chưa chạy hoặc sai địa chỉ. Các cài đặt khác xem trong [README của extension](vscodebert/README.md).

Muốn sửa extension thì mở riêng thư mục `vscodebert` bằng VS Code, chạy `npm install` rồi `npm run compile`, sau đó nhấn F5.

Thử mô hình không qua server:

```bash
python trainCodeBERT.py predict --model codebert_vuln --code "def f(p): return yaml.unsafe_load(p)"
```

## 4. Train lại mô hình

```bash
python trainCodeBERT.py train --csv data.csv --out codebert_vuln
```

Mặc định 30 epoch, batch 8, learning rate 3e-5. Mô hình trong repo được train 30 epoch trên GPU (CUDA).

## 5. Đánh giá

```bash
python evaluate.py      # khoảng 30 phút trên CPU, ghi docs/results/evaluation.json
pip install matplotlib
python stats.py         # thống kê và vẽ lại biểu đồ trong docs/figures
```

Tỉ lệ nhận đúng CVE (các CVE dùng chung `CodeSnippet` được tính là đúng như nhau):

| Phép đo | Số đoạn code | Đúng ở vị trí đầu | Đúng trong 5 vị trí đầu |
|---|---|---|---|
| Tên đã học | 1.568 | 97,8% | 100% |
| Tên đã học, đặt trong ngữ cảnh mới | 4.530 | 76,9% | 87,6% |
| Hàm thật có chứa tên đã học | 599 | 30,4% | 41,6% |
| Toàn bộ hàm thật từ commit vá | 1.669 | 13,3% | 20,4% |

So với cách chỉ so khớp tên, ở ngưỡng mặc định 0,6:

| | Mô hình CodeBERT | So khớp tên |
|---|---|---|
| Đúng CVE khi cảnh báo, trên hàm thật có lỗ hổng | 59,2% | 23,0% |
| Cảnh báo nhầm, trên 3.000 hàm của thư viện chuẩn Python | 6,3% | 31,7% |

## 6. Hạn chế

- Mô hình nhận ra code **giống** một CVE đã biết, chưa phân biệt được bản có lỗ hổng với bản đã vá. Cảnh báo là gợi ý để tra cứu, không phải kết luận.
- Mô hình học từ tên hàm chứ không phải cả đoạn code, nên kết quả trên hàm thật thấp hơn nhiều so với trên tên đã học.
- Điểm CVSS mô hình ước lượng lệch trung bình 0,35 điểm với lỗ hổng đã học. Với lỗ hổng chưa học, kết quả không tốt hơn việc luôn lấy điểm trung bình (lệch 1,63 so với 1,46 điểm).
- Những tên xuất hiện ở nhiều CVE như `eval()` (42 CVE) bị chia nhỏ xác suất nên thường không đạt ngưỡng 0,6.
- Extension không kiểm tra phiên bản thư viện đang cài.

## Thành viên

| Họ tên | MSSV |
|---|---|
| Phạm Vũ | 24522040 |
| Nguyễn Hùng Phong | 24521339 |

**Giảng viên hướng dẫn:** PGS. TS. Nguyễn Tấn Cầm
