# Hướng dẫn kiểm tra thủ công

> **Tình trạng (25/11/2026):** 100 dòng trong `sample.csv` đã được **AI (Claude)** rà soát, xem cột `nguoi_danh_gia`; **chưa có người xác nhận**.
> Kết quả: 70 `Co`, 16 `Khong`, 14 `Khong_chac`. Bỏ qua `Khong_chac`: 70/86 = 81,4% ± 8,2%. Tính cả 14 dòng chưa chắc, tỉ lệ nằm giữa 70% và 84%.
> Mẫu được lấy từ bộ 8.518 cặp. Sau khi lọc lại còn 8.421 cặp, dòng 50 và 75 (đều `Khong`) đã bị loại. Với 98 dòng còn lại: 70 `Co`, 14 `Khong`, 14 `Khong_chac`, tức 70/84 = 83,3%.
> AI đọc diff và mô tả lỗ hổng, không mở từng commit hay chạy code. Khi báo cáo phải ghi là "rà soát bằng AI", không ghi "kiểm tra thủ công".
> Khi người kiểm tra lại một dòng, đổi `nguoi_danh_gia` thành tên mình.

## Mục đích

Script tự động **giả định**: mọi hàm bị commit vá lỗi sửa đổi đều là "hàm có lỗ hổng". Giả định này không phải lúc nào cũng đúng. Một commit vá thường kèm thêm những thay đổi khác như đổi tên biến, thêm type hint hay sửa log.

Kiểm tra thủ công là lấy ngẫu nhiên 100 cặp hàm và để **người** xem xét xem giả định có đúng không. Kết quả là con số *"X% nhãn trong bộ dữ liệu là đúng"* để đưa vào báo cáo. Đây là cách các bộ dữ liệu như CVEfixes hay PrimeVul đánh giá chất lượng của mình.

## Câu hỏi duy nhất cho mỗi dòng

> **Thay đổi trong hàm này có phải là một phần của việc vá lỗ hổng được mô tả không?**

Bạn **không cần** hiểu hết code, **không cần** tự tìm ra cách khai thác. Chỉ cần đối chiếu *lỗ hổng là gì* với *diff đổi cái gì*.

## Các bước cho mỗi dòng (khoảng 1–3 phút)

1. **Đọc lỗ hổng.** Mở `advisory_url` (trang osv.dev), đọc tiêu đề và đoạn đầu mô tả. Cột `cwe` cho biết loại lỗi.
2. **Đọc diff** trong cột `diff`: dòng `-` là code cũ (có lỗi), dòng `+` là code mới (đã vá).
3. **Đối chiếu** theo bảng bên dưới rồi điền `lien_quan`.
4. Nếu diff quá ngắn hoặc khó hiểu, mở `commit_url` để xem toàn bộ commit trên GitHub.
5. Ghi `ghi_chu` ngắn khi chọn `Khong` hoặc `Khong_chac`, vì sẽ dùng làm ví dụ trong báo cáo.

## Tiêu chí

| Điền | Khi nào | Dấu hiệu |
|---|---|---|
| `Co` | Thay đổi trực tiếp sửa lỗi, hoặc là phần không thể thiếu của bản vá | Thêm kiểm tra đầu vào, escape, kiểm tra quyền; bỏ `pickle`/`eval`; thêm giới hạn kích thước/thời gian; đổi hàm nguy hiểm sang hàm an toàn; bỏ tham số gây lỗi |
| `Khong` | Thay đổi không liên quan đến lỗ hổng | Chỉ thêm type hint, đổi tên, sửa docstring/log, format code, refactor không đổi hành vi, sửa một tính năng khác hẳn mô tả |
| `Khong_chac` | Có thể liên quan nhưng không đủ thông tin để khẳng định | Thay đổi gián tiếp (thêm tham số để hàm khác dùng), hoặc lỗ hổng phức tạp mà diff không tự giải thích được |

Mẹo: hỏi *"Nếu chỉ hoàn tác riêng thay đổi này, lỗ hổng có quay lại không?"* Nếu có thì `Co`. Nếu không ảnh hưởng gì thì `Khong`.

## Ví dụ từ chính file mẫu

**Dòng 2 → `Co`.** *Stanza: RCE via pickle deserialization*, CWE-502.
```diff
-    raw = pickle.dumps(pos_dict, protocol=4)
+    raw = orjson.dumps(pos_dict)
```
Lỗ hổng là pickle, và bản vá bỏ pickle chuyển sang JSON. Đây chính là bản vá.

**Dòng 12 → `Co`.** *CSV Formula Injection*, CWE-1236.
```diff
             value = str(value).replace(os.linesep, ' ').rstrip()
+            value = escape_csv(value)
```
Bản vá thêm bước escape trước khi ghi ra CSV, đúng với mô tả lỗ hổng.

**Dòng 9 → `Co`.** *Unauthenticated Command Execution*, CWE-306.
```diff
     app = create_app(port=port)
+    enforce_bind_policy(host)
```
Bản vá chặn việc mở server ra mạng ngoài khi chưa có xác thực, nên vẫn là một phần của bản vá dù chỉ một dòng.

**Dòng 5 → `Khong`.** *Improper Authentication in Flask-AppBuilder*, CWE-287.
```diff
-    def auth_ldap_server(self):
+    def auth_ldap_server(self) -> str:
```
Diff chỉ thêm type hint, không đổi hành vi. Commit vá có sửa hàm khác, còn hàm này bị kéo theo. Ghi chú: "chỉ thêm type hint".

**Dòng 4 → `Khong`.** *LiteLLM: arbitrary local file read via `vertex_ai_credentials`*, CWE-22.
```diff
-    if "https" in model:
+    if model.startswith(("http://", "https://")):
```
Lỗ hổng là đọc file qua `vertex_ai_credentials`. Diff này sửa cách nhận diện URL trong module `oobabooga`, khác chỗ. Ghi chú: "sửa chỗ khác, không phải vertex credentials".

**Dòng 3 → `Co`.** *Twisted: HTTP/2 DoS*, lỗi kiểm soát luồng.
```diff
+                networkProducer.registerProducer(self._channel, True)
```
Diff đăng ký producer để transport tạo back pressure, đúng phần kiểm soát luồng. (Bản đầu của hướng dẫn ghi `Khong_chac` vì chỉ xem phần đầu diff.)

**Dòng 30 → `Khong_chac`.** *Hydra: unsafe callable resolution*. Diff chỉ truyền `target_whitelist` cho hàm khác, bản thân hàm này không thể hiện lỗi.

## Cách làm cho nhanh và công bằng

- **Chia đôi**: Phong làm dòng 1–50, Vũ làm dòng 51–100. Mỗi người khoảng 1–1,5 giờ.
- **Làm chéo 20 dòng** (vd. dòng 1–10 và 51–60 cả hai cùng làm, không xem bài nhau), rồi so sánh. Nếu hai người đồng ý trên ~80% số dòng thì tiêu chí đủ rõ, và đây là một con số hay để đưa vào báo cáo. Dòng nào hai người khác ý thì thảo luận rồi chốt một đáp án.
- Làm trên Google Sheets cho tiện: File → Import → Upload `sample.csv`. Xong thì File → Download → CSV, chép đè lên `docs/manual_review/sample.csv`.
- Không biết thì chọn `Khong_chac`, đừng đoán. Script tính tỉ lệ sẽ bỏ qua các dòng này.

## Sau khi điền xong

```bash
python crawler/sample_review.py --score
```
Ví dụ kết quả: `Tỉ lệ nhãn đúng (bỏ qua Khong_chac): 82.0% ± 8.0% (95% CI, n=89)`.

Câu đưa vào báo cáo: *"Kiểm tra thủ công 100 cặp hàm chọn ngẫu nhiên cho thấy X% thay đổi thực sự thuộc bản vá lỗ hổng (khoảng tin cậy 95%: ±Y%). Các trường hợp sai nhãn chủ yếu là [thêm type hint / refactor / sửa chỗ khác trong cùng commit]."*
