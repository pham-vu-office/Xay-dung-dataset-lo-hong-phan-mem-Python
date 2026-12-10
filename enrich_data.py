#!/usr/bin/env python3
"""
Bổ sung thông tin cho data.csv từ dữ liệu OSV, nối theo mã CVE (giống VLOOKUP trong Excel).

    python enrich_data.py        # ghi data/data_enriched.csv

data.csv giữ nguyên. File mới có 5 cột cũ và thêm các cột bên dưới.
CVE nào không có trong OSV thì các cột thêm để trống.
"""
import csv

# Tên cột mới -> tên cột trong data/osv_pypi.csv
NEW_COLUMNS = {
    "Package": "package",  # thư viện trên PyPI
    "CWE": "cwe",  # loại lỗi
    "FixedVersion": "fixed_versions",  # phiên bản đã vá
    "FixCommit": "fix_commits",  # link commit vá trên GitHub
    "OsvScore": "score",  # điểm CVSS theo OSV, dùng để đối chiếu với cột Score
}


def read_data(path="data.csv"):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, skipinitialspace=True))


def read_osv(path="data/osv_pypi.csv"):
    """Trả về {mã lỗ hổng: dòng OSV}. Một lỗ hổng có thể có nhiều mã (CVE, GHSA, PYSEC)."""
    csv.field_size_limit(10**9)
    table = {}
    with open(path, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            for vuln_id in [row["ID"], *row["osv_ids"].split("|")]:
                table.setdefault(vuln_id.strip(), row)
    return table


def main(out="data/data_enriched.csv"):
    rows, osv = read_data(), read_osv()
    found = 0
    for row in rows:
        match = osv.get(row["ID"].strip())
        found += match is not None
        for new, old in NEW_COLUMNS.items():
            row[new] = match[old] if match else ""
    with open(out, "w", encoding="utf-8-sig", newline="") as f:  # utf-8-sig để Excel hiện đúng ký tự
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"Đã ghi {out}: {len(rows)} CVE, {found} CVE được bổ sung thông tin từ OSV")


if __name__ == "__main__":
    main()
