# Thống kê bộ dữ liệu

_Tự sinh bởi `python crawler/stats.py`. Đừng sửa tay: chạy lại script khi dữ liệu đổi._

## 1. Danh sách lỗ hổng (`data/osv_pypi.csv`)

| Chỉ số | Giá trị |
|---|---|
| Số lỗ hổng (sau khi gộp PYSEC/GHSA) | 7.182 |
| Số package PyPI | 1.721 |
| Có CVE ID | 6.856 (95%) |
| Có điểm CVSS | 6.758 (94%) |
| Có CWE | 6.466 (90%) |
| Có link commit vá trên GitHub | 4.467 (62%) |
| Năm công bố | 2005–2026 |

| Mức độ | Số lỗ hổng |
|---|---|
| Critical | 897 |
| High | 2.709 |
| Medium | 2.955 |
| Low | 465 |

## 2. Làm sạch cặp hàm

| Bước | Còn lại | Bị loại |
|---|---|---|
| `input_rows` | 31.071 |  |
| `after_keep_modified` | 19.760 | 11.311 |
| `after_drop_commits_over_20_funcs` | 12.171 | 7.589 |
| `after_drop_non_handwritten_files` | 12.154 | 17 |
| `after_drop_tiny_functions` | 11.944 | 210 |
| `after_dedupe` | 9.050 | 2.894 |
| `after_drop_label_conflicts` | 8.518 | 532 |

## 3. Bộ dữ liệu cuối (`data/dataset/`)

| Tập | Cặp hàm | Lỗ hổng |
|---|---|---|
| train | 6.819 | 2.366 |
| valid | 850 | 315 |
| test | 849 | 324 |
| **Tổng** | **8.518** | **3.005** |

Mỗi cặp cho 2 mẫu khi train (code trước khi vá = có lỗ hổng, sau khi vá = đã vá), tức 17.036 mẫu cân bằng 50/50. Độ dài hàm trung vị 28 dòng.

| CWE | Tên | Số cặp |
|---|---|---|
| CWE-22 | Path traversal | 690 |
| CWE-400 | Cạn tài nguyên (DoS) | 581 |
| CWE-200 | Lộ thông tin | 496 |
| CWE-770 | Không giới hạn tài nguyên | 466 |
| CWE-918 | SSRF | 458 |
| CWE-79 | XSS | 440 |
| CWE-94 | Code injection | 355 |
| CWE-20 | Kiểm tra đầu vào | 352 |
| CWE-502 | Deserialization | 341 |
| CWE-89 | SQL injection | 232 |
| CWE-863 | Phân quyền sai | 227 |
| CWE-59 | Symlink | 182 |

| Package | Số cặp |
|---|---|
| django | 315 |
| nltk | 219 |
| vllm | 216 |
| aiohttp | 182 |
| apache-airflow | 171 |
| nova | 157 |
| open-webui | 153 |
| ansible | 124 |
| weblate | 118 |
| matrix-synapse | 106 |
| mlflow | 105 |
| mcp | 81 |

## 4. Biểu đồ

![1_vulns_by_year.png](figures/1_vulns_by_year.png)
![2_severity.png](figures/2_severity.png)
![3_top_cwe.png](figures/3_top_cwe.png)
![4_cleaning_funnel.png](figures/4_cleaning_funnel.png)
![5_function_length.png](figures/5_function_length.png)
![6_top_packages.png](figures/6_top_packages.png)
