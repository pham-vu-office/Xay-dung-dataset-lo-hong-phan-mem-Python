# Xay-dung-dataset-lo-hong-phan-mem-Python
## 1. Cách tổ chức file
```
📁data
    ↪ data.csv
📁VSCode Extension
    ↪ extension.ts (file chính)
    ↪ package.js
📁model
    ↪ codeBERT.py

  ...
```
## 2. Cách tổ chức Dataset
Tiêu đề (Title) | Mức độ nghiệm trọng (Score) | Thông tih mô tả (Description)| Code
- Định dạng file: `data.csv`
## 3. Cách thức sử dụng (Sử dụng Python [numpy, pandas])
- Thu thập dữ liệu thô (raw data) -> chỉnh sửa file thu thập sao cho định dạng khớp với `Cách tổ chức Dataset` -> Xuất ra file csv hoàn chỉnh (`code_data.csv`)
## 4. VSCode Extension
- Phiên bản VSCode sử dụng: `1.42.0`
- Triển khai code trong `extension.ts`
## 5. Git
- Mỗi người commit trong nhánh tên mình (`phamvu` / `hungphong`) -> kiểm tra / test code của nhau -> merge vào trong nhánh main
## 6. Sản phẩm cuối cùng
- Xây dựng model phát hiện lỗ hỏng đưa ra những warning cho người dùng biết bằng cách đưa ra đề xuất khi rê chuột vào method.
