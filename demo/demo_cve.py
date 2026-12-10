# File minh hoạ cho extension CodeBERT Vulnerability Scanner. Chỉ để quét, không chạy.
# Năm hàm đầu gọi các API từng xuất hiện trong CVE của bộ dữ liệu, ba hàm cuối là code bình thường.
import ast
import tempfile

import jinja2
import xmltodict
import yaml


# Đọc file cấu hình YAML
def read_config(path):
    with open(path) as f:
        return yaml.unsafe_load(f)


# Tạo thư mục tạm để xử lý file người dùng tải lên
def make_workspace():
    return tempfile.mkdtemp()


# Đổi chuỗi người dùng nhập thành giá trị Python
def parse_value(text):
    return ast.literal_eval(text)


# Xuất dữ liệu ra XML
def export_xml(data):
    return xmltodict.unparse(data)


# Tạo trang chào từ mẫu do người dùng cung cấp
def render_page(template, user):
    return jinja2.Template(template).render(user=user)


def average(values):
    if not values:
        return 0
    return sum(values) / len(values)


def count_words(text):
    words = text.lower().split()
    return len(words)


def bmi(weight, height):
    return round(weight / height ** 2, 1)
