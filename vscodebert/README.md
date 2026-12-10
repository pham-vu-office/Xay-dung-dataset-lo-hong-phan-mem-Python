# CodeBERT Vulnerability Scanner

Extension VS Code cảnh báo các hàm Python có thể có lỗ hổng, dùng mô hình CodeBERT chạy trên server FastAPI ở máy của bạn. Đồ án môn IE105.

> Đây là bản minh hoạ cho bộ dữ liệu của nhóm. Mô hình còn bỏ sót và báo nhầm nhiều, không dùng thay cho công cụ kiểm tra bảo mật.

## Cài đặt

1. Trong VS Code, mở tab **Extensions**, bấm **...** rồi **Install from VSIX...** và chọn file `codebert-vuln-scanner-0.1.0.vsix`.
   Hoặc chạy `code --install-extension codebert-vuln-scanner-0.1.0.vsix`.
2. Chạy server từ thư mục gốc của repo (PowerShell):

   ```powershell
   pip install fastapi uvicorn torch transformers
   $env:MODEL_DIR="codebert_pairs"
   python -m uvicorn app:app --host 127.0.0.1 --port 8000
   ```

   Dùng `codebert_vuln` thay cho `codebert_pairs` nếu muốn chạy model cũ.
3. Mở `demo/demo_vuln.py` và lưu file (Ctrl+S). Hàm bị nghi ngờ sẽ được gạch chân.

## Lệnh (Ctrl+Shift+P)

- `Vulnerability Scanner: Scan Current File`
- `Vulnerability Scanner: Clear Findings`

## Cấu hình

| Tên | Mặc định | Ý nghĩa |
|---|---|---|
| `vulnScanner.serverUrl` | `http://127.0.0.1:8000` | Địa chỉ server |
| `vulnScanner.apiKey` | trống | Gửi kèm nếu server đặt `API_KEY` |
| `vulnScanner.minConfidence` | `0.6` | Chỉ hiện cảnh báo từ độ tin cậy này |
| `vulnScanner.scanOn` | `save` | `save`, `type` hoặc `manual` |
| `vulnScanner.debounceMs` | `1500` | Thời gian chờ sau khi ngừng gõ (khi `scanOn` là `type`) |

Nội dung file Python đang mở được gửi tới `serverUrl`. Mặc định là máy của bạn.

## Phát triển

```powershell
npm ci
npm run compile   # src/*.ts -> out/*.js
npm test          # chạy src/test/extension.test.ts trong VS Code, không cần model
npm run package   # tạo file .vsix
```
