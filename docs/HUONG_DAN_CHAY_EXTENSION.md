# Chạy extension với model mới

Cần có: Python, VS Code, Git và [Git LFS](https://git-lfs.com) (để tải file model khoảng 500 MB).

## 1. Lấy code và model

Tải vào một thư mục mới để không đụng tới bản đang làm dở:

```powershell
git lfs install
git clone -b hungphong https://github.com/pham-vu-office/Xay-dung-dataset-lo-hong-phan-mem-Python.git do-an-extension
cd do-an-extension
```

Lệnh `git clone` tải khoảng 1 GB (model cũ và model mới). Kiểm tra model đã tải đủ:

```powershell
(Get-Item codebert_pairs\model.safetensors).Length
```

Phải ra `498612824`. Nếu chỉ ra hơn 100 thì đó mới là file tạm của Git LFS, chạy `git lfs pull`.

## 2. Cài extension (một lần)

```powershell
pip install fastapi uvicorn torch transformers
code --install-extension vscodebert\codebert-vuln-scanner-0.1.0.vsix --force
```

Trong VS Code, nhấn Ctrl+Shift+P, chọn **Developer: Reload Window**.

## 3. Bật server (mỗi lần dùng)

Đứng ở thư mục gốc của repo:

```powershell
$env:MODEL_DIR="codebert_pairs"
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Chờ dòng `Uvicorn running on http://127.0.0.1:8000` và để nguyên terminal. Mở http://127.0.0.1:8000/health, thấy `"kind":"pairs"` là đúng model mới.

## 4. Quét thử

Mở `demo/demo_vuln.py`, nhấn Ctrl+S. Nhấn Ctrl+Shift+M để xem danh sách cảnh báo.

Kết quả khi nhóm chạy thử: 5 cảnh báo, gồm 3 đúng và 2 nhầm (`extract_safe`, `find_user_safe`), bỏ sót 3 hàm có lỗi. Đây là giới hạn của model, không phải lỗi cài đặt.

## Khi gặp lỗi

| Hiện tượng | Cách xử lý |
|---|---|
| `Scanner offline` ở thanh dưới của VS Code | Server chưa bật hoặc bị lỗi. Xem terminal chạy server, rồi nhấn Ctrl+S lại |
| `No findings` | Extension và server vẫn chạy, model không cảnh báo hàm nào |
| Port 8000 đang được dùng | Tắt server cũ bằng Ctrl+C ở terminal kia |
| `Could not import module "app"` | Terminal không đứng ở thư mục gốc của repo |
| Lỗi đọc `model.safetensors` | Model chưa tải đủ, chạy `git lfs pull` |
