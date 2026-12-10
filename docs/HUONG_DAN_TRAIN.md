# Hướng dẫn train model mới trên máy có GPU

Model mới phân loại một hàm Python là **có lỗ hổng** hay **đã vá**, dùng bộ dữ liệu `data/dataset/` (8.421 cặp hàm). Máy train **không cần cả repo**, chỉ cần:

| Cần chép | Dung lượng |
|---|---|
| `train_pairs.py` | 16 KB |
| `data/dataset/` (`train`, `valid`, `test.jsonl.gz`) | khoảng 6 MB |

Giữ nguyên cấu trúc thư mục: `train_pairs.py` nằm cạnh thư mục `data/`.

## 1. Yêu cầu

- GPU NVIDIA, từ 4 GB bộ nhớ, đã cài driver (lệnh `nvidia-smi` chạy được).
- Python mà PyTorch bản CUDA hỗ trợ (xem https://pytorch.org/get-started/locally). Không cần cài riêng CUDA Toolkit.
- Internet ở lần chạy đầu, để tải model gốc `microsoft/codebert-base` (khoảng 500 MB, tự tải).

## 2. Cài đặt (PowerShell, trong thư mục chứa `train_pairs.py`)

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
```
Cài PyTorch **bản CUDA**: lấy đúng lệnh trên trang PyTorch (chọn Windows, Pip, Python, CUDA). Lệnh có dạng:
```powershell
python -m pip install torch --index-url https://download.pytorch.org/whl/cuXXX
```
Rồi cài thư viện còn lại:
```powershell
python -m pip install transformers
```
Kiểm tra, phải thấy `True`:
```powershell
python -c "import torch; print(torch.__version__, torch.cuda.is_available())"
```
Nếu ra `False`: phiên bản có `+cpu` là cài nhầm bản CPU (gỡ bằng `python -m pip uninstall -y torch` rồi cài lại); `nvidia-smi` lỗi là thiếu driver.

## 3. Chạy thử (khoảng 1 phút)

```powershell
python train_pairs.py train --smoke
```
Phải thấy dòng `[i] GPU: ...`. Số liệu của lần chạy thử **không có ý nghĩa**, chỉ để biết mọi thứ chạy được.

## 4. Train thật

```powershell
python train_pairs.py train
```
- Mỗi 100 batch script in ra thời gian còn lại của epoch. Tối đa 5 epoch, tự dừng sớm nếu kết quả trên tập valid không tốt lên sau 2 epoch.
- Báo `CUDA out of memory`, hoặc GPU chỉ có 4 GB: chạy lại với `--batch-size 4 --grad-accum 4`. Vẫn thiếu thì `--batch-size 2 --grad-accum 8`.
- Sau mỗi epoch tốt nhất, model được lưu ngay, nên lỡ tắt máy giữa chừng vẫn còn bản tốt nhất đến lúc đó (nhưng chưa có kết quả test).
- **Không chỉnh tham số theo kết quả test.** Tập test chỉ dùng một lần ở cuối; nếu cần thử cấu hình khác thì so sánh bằng kết quả valid trong `train_config.json`.

## 5. Kết quả

Tất cả nằm trong thư mục `codebert_pairs/`:

| File | Nội dung |
|---|---|
| `test_metrics.json` | **Kết quả cuối trên tập test**, dùng cho báo cáo |
| `train_config.json` | Cấu hình, epoch tốt nhất, kết quả valid từng epoch |
| `model.safetensors`, `config.json`, `tokenizer*` | Model (khoảng 500 MB) |

Cách đọc:
- **ROC-AUC**: đoán bừa = 0,5. Baseline TF-IDF đạt 0,583, CodeBERT cần cao hơn.
- **Đúng theo cặp**: mốc **không phải 0,5** mà khoảng 0,76, vì chỉ đoán "hàm ngắn hơn là bản có lỗ hổng" đã được chừng đó. Script in mốc này ngay dưới kết quả.
- **F1** đứng một mình dễ gây hiểu nhầm: luôn đoán "có lỗ hổng" đã được 0,667.

## 6. Mang model về máy chạy extension

1. Chép cả thư mục `codebert_pairs/` vào **thư mục gốc của repo** (cạnh `app.py`). Repo đã có sẵn model đã train ở thư mục này, chép đè lên nếu train lại.
2. Chạy API với model mới:
   ```powershell
   $env:MODEL_DIR="codebert_pairs"; uvicorn app:app --host 127.0.0.1 --port 8000
   ```
   Mở http://127.0.0.1:8000/health, phải thấy `"kind": "pairs"`.
3. Mở extension như cũ (F5 trong thư mục `vscodebert`). Với model mới, cảnh báo hiện "Có thể có lỗ hổng" kèm độ tin cậy; model không cho biết CVE hay điểm CVSS.
4. Muốn quay lại model cũ: chạy `uvicorn` không đặt `MODEL_DIR` (mặc định `codebert_vuln`).

Gửi lại cho nhóm hai file `test_metrics.json` và `train_config.json` để đưa vào báo cáo.
