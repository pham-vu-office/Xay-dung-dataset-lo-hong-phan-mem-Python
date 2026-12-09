# CodeBERT Vulnerability Scanner
# Nhóm: Dataset lỗ hổng phần mềm Python - Phạm Vũ (24522040), Nguyễn Hùng Phong (24521339)

# Tổng quan
- Extension trong VSCode quét các tệp file Python và tìm ra lỗ hổng trong editor dựa vào dataset có sẵn

## Features
Báo cáo các phát hiện dưới dạng chẩn đoán (Diagnostics) của VS Code:
- `Errors`: dành cho các lỗ hổng có mức độ nghiêm trọng critical và high.
- `Warnings`: dành cho các lỗ hổng có mức độ medium (trung bình).
- `Information`: Thông tin lỗ hổng.

## Requirements

- Một máy chủ FastAPI đang hoạt động và cung cấp API endpoint POST /analyze (ví dụ: file app.py trong repository này).
+ Mac/Linux: `MODEL_DIR=codebert_vuln uvicorn app:app --host 127.0.0.1 --port 8000`
+ Window: `$env:MODEL_DIR="codebert_vuln"; uvicorn app:app --host 127.0.0.1 --port 8000`
- Phiên bản VS Code sử dụng: `^1.85.0`.

## Lệnh

- `vulnScanner.scanFile` (**Vulnerability Scanner: Scan Current File**): Quét tệp Python đang sử dụng trong editor
- `vulnScanner.clear` (**Vulnerability Scanner: Clear Findings**): Xóa tất cả các chẩn đoán lỗi.

## Extension Settings

- `vulnScanner.serverUrl` (Default: `http://127.0.0.1:8000`): URL của máy chủ FastAPI.
- `vulnScanner.apiKey` (Default: ""): Được gửi dưới dạng header X-API-Key nếu máy chủ có thiết lập API_KEY.
- `vulnScanner.minConfidence` (Default: `0.6`, phạm vi từ `0` đến `1`): Độ tin cậy tối thiểu của mô hình để báo cáo các phát hiện (lỗ hổng bảo mật).
- `vulnScanner.scanOn` (Default: `"save"`, các tùy chọn: `"save"`, `"type"`, `"manual"`): Xác định thời điểm kích hoạt quá trình quét.
- `vulnScanner.debounceMs` (Default: `1500`): Thời gian trì hoãn (tính bằng mili giây) trước khi thực hiện quét khi vulnScanner.scanOn được đặt là `"type"`.
