# Nguồn tri thức

`sources.yaml` khai báo nguồn, parser, tệp và phạm vi lựa chọn. `sources.lock.json` là biên nhận của lần thu đã kiểm tra, gồm commit hoặc hash snapshot, bytes, SHA-256 từng tệp, thời gian UTC, license và phiên bản parser. Bộ cài chỉ mang registry, lock và quan hệ curated. Tệp nguồn đầy đủ, model và vector nằm trong volume quản trị riêng.

| Nguồn | Phần được dùng | Ghi nguồn |
|---|---|---|
| MITRE Enterprise ATT&CK | Windows Persistence/C2, năm candidate của detector, parent và mitigation có quan hệ STIX | MITRE Corporation, lưu cùng LICENSE.txt. [Điều khoản tại revision đã nhập](https://github.com/mitre-attack/attack-stix-data/blob/a8db2f52eb933c9c99060c123e088b3326d3a607/LICENSE.txt) |
| ForensicArtifacts | Định nghĩa Windows trong windows.yaml và wmi.yaml, đường dẫn và phụ thuộc có trong nguồn | ForensicArtifacts contributors, Apache-2.0. [License tại revision đã nhập](https://github.com/ForensicArtifacts/artifacts/blob/9d4ac03f3918829e20ea29fbdd4a33cac4b7a8e7/LICENSE) |
| Sysmon | Sáu heading Event ID của tài liệu Microsoft Learn | Mark Russinovich, Thomas Garnier và Microsoft. Bản HTML được thu cục bộ, dẫn lại heading nguồn. [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) |
| Zeek | Trang conn/dns/http/ssl và bảng trường của bốn kiểu Info, edition lấy từ tiêu đề HTML | The Zeek Project, CC BY 4.0. [Tài liệu](https://docs.zeek.org/en/lts/reference/logs/) · [License](https://github.com/zeek/zeek-docs/blob/master/LICENSE) |
| Playbook nội bộ | verify/preserve/monitor và các bước có điều kiện theo từng rule | Quyền sử dụng trong đồ án. File triển khai và SHA nằm trong registry. |
| Sigma tùy chọn | Metadata của từng rule được quản trị viên duyệt | Tắt mặc định, cần chọn file và xem điều khoản trước khi nạp. [SigmaHQ](https://github.com/SigmaHQ/sigma/blob/master/LICENSE) |

BGE-M3 và multilingual-e5-small được lấy riêng theo commit, CPU inference cục bộ. Xem model card và license khi phân phối weights. [BGE-M3](https://huggingface.co/BAAI/bge-m3/tree/5617a9f61b028005a4858fdac845db406aefb181) · [multilingual-e5-small](https://huggingface.co/intfloat/multilingual-e5-small/tree/614241f622f53c4eeff9890bdc4f31cfecc418b3)

Quy trình cập nhật, nhập một nguồn nội bộ và rollback ở [runbook](../../docs/RAG_RUNBOOK.md). Chi tiết membership và cách kiểm trích dẫn ở [kiến trúc](../../docs/RAG_ARCHITECTURE.md).
