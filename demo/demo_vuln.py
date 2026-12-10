"""File thử extension CodeBERT Vulnerability Scanner. Chỉ để quét, KHÔNG chạy và không dùng code này.

Các hàm *_unsafe có lỗ hổng cố ý, các hàm *_safe là bản đã sửa. Mô hình có thể bỏ sót hoặc báo nhầm.
"""
import os
import pickle
import sqlite3
import subprocess
import tarfile

import yaml

BASE_DIR = "/srv/uploads"


# CWE-22: path traversal
def read_file_unsafe(filename):
    path = os.path.join(BASE_DIR, filename)
    with open(path) as f:
        return f.read()


def read_file_safe(filename):
    base = os.path.realpath(BASE_DIR)
    path = os.path.realpath(os.path.join(base, filename))
    if os.path.commonpath([base, path]) != base:
        raise ValueError("Invalid path")
    with open(path) as f:
        return f.read()


# CWE-22: giải nén file tar
def extract_unsafe(archive, dest):
    with tarfile.open(archive) as tar:
        tar.extractall(dest)


def extract_safe(archive, dest):
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")


# CWE-89: SQL injection
def find_user_unsafe(conn: sqlite3.Connection, name):
    return conn.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchone()


def find_user_safe(conn: sqlite3.Connection, name):
    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()


# CWE-78: command injection
def ping_unsafe(host):
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def ping_safe(host):
    if not host.replace(".", "").isalnum():
        raise ValueError("Invalid host")
    return subprocess.check_output(["ping", "-c", "1", host])


# CWE-502: deserialization
def load_session_unsafe(data):
    return pickle.loads(data)


def load_config_unsafe(text):
    return yaml.load(text, Loader=yaml.Loader)


def load_config_safe(text):
    return yaml.safe_load(text)
