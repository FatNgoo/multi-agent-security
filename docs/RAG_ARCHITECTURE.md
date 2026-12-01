# Kiến trúc kho tri thức và Hybrid RAG

## Từ nguồn tới một snapshot

CLI quản trị đọc registry trong image. `sync --resolve` ghi revision đã phân giải vào lock trong volume. Với Git, bộ thu tải đúng các tệp đã kê ở commit SHA. Với HTML, SHA-256 của bytes được lưu nguyên vẹn. `sync` thông thường kiểm từng hash trong lock, ưu tiên bản raw cục bộ. Lock trong volume có ưu tiên hơn lock đóng kèm. Fetch giới hạn host HTTPS, redirect cùng host, kích thước, thời gian và kiểu nội dung. YAML dùng safe loader, chặn alias và độ lồng quá mức. Chỉ file dưới thư mục curated được đọc làm nguồn nội bộ.

ATT&CK bỏ object deprecated/revoked trước khi chọn theo Windows và giao với hai tactic. Các sub-technique đa tactic vẫn được chọn. Parser nối hai đầu quan hệ bằng STIX ID, giữ chiều `subtechnique-of` từ con tới cha, `mitigates` từ biện pháp tới kỹ thuật. Bản ghi chứa external ID, phiên bản, modified, nguồn tham khảo và tên tactic. Parser artifact lấy định nghĩa và đường dẫn registry/file, cùng metadata nguyên bản. Sysmon có cặp provider–event ID. Zeek dùng stream, tên và kiểu trường từ định nghĩa `Info`. Local playbook xuất nội dung từ module của dự án sau khi hash file khớp phiên bản. Source mới muốn có tác động tới bộ phát hiện cần một thay đổi detector riêng.

| Định danh | Yếu tố quyết định | Vai trò |
|---|---|---|
| document_id | source ID và native ID | Đối chiếu cùng tài liệu qua các lần cập nhật, đơn vị nhãn benchmark |
| document_version_id | SHA-256 của record chuẩn hóa gồm provenance, trừ giờ thu lại | Giữ phiên bản văn bản cụ thể |
| chunk_id | UUIDv5 theo version, phiên bản chunker, thứ tự và hash văn bản | Point trong Qdrant, khóa trích dẫn có tiền tố kb: |
| snapshot_id | Manifest, tập chunk, quan hệ, chữ ký embedding và phiên bản parser/chunker | Chốt kho của một job tại enqueue |
| evidence_id | Bản ghi log SQL của dataset | Tra lại quan sát theo dataset, scope, thời gian và record_index |

Đơn vị đầu tiên là object hoặc heading. Văn bản dài được chia thành cửa sổ có 64 token chồng nhau. Với hybrid, đếm offset bằng tokenizer pinned, dành chỗ cho title/ID/prefix dưới trần 512 của encoder. BM25 độc lập dùng cửa sổ 480 từ. Số chunk vì thế có thể khác dù cùng 209 tài liệu. Bảng chunk sets giữ kết quả chia theo document version, chunker và signature. Vector cache dùng hash của signature và chính văn bản đã embed. Hai nguồn có văn bản trùng vẫn giữ provenance riêng.

## Lưu trữ và publish

SQL giữ `knowledge_sources`, `knowledge_documents`, `knowledge_document_versions`, `knowledge_chunks`, `knowledge_chunk_sets`, `knowledge_snapshots`, `knowledge_snapshot_members`, `knowledge_links`, `knowledge_builds` và pointer `knowledge_active` tại slot 1. Metadata SQLAlchemy tạo các bảng mới trong migration hiện có. Chuỗi migration evidence vẫn đọc được DB cũ. Bảng builds ghi lần staging, thành công hoặc lỗi đã rút gọn. Mỗi collection dense có tên theo deployment, snapshot và build. Một PostgreSQL advisory lock cùng file lock trên volume bảo vệ publisher. SQLite kiểm chứng dùng file lock.

Publisher xác minh hash, schema, các mục P0 bắt buộc và ID duy nhất. Collection mới được nạp theo nhóm. Trước publish, nó kiểm dimension, số point, danh sách UUID và một truy vấn bằng point thật. SQL commit pointer sau khi hoàn tất. Rollback đổi pointer sang snapshot ready, giữ nguyên version cũ cho job đang chạy hoặc lịch sử. Snapshot rút nguồn bỏ membership của nguồn ấy. Triển khai giữ các snapshot cũ để phục vụ lịch sử. Quản trị viên cần tính dung lượng cho cả các collection đó và staging dang dở sau sự cố.

## Từ câu hỏi tới trích đoạn

`KnowledgeService.search` nhận query, vai trò, filters, mode, top_k và snapshot. Server khóa kiểu filter, top_k 1–20 và query tối đa 1.000 ký tự. Các giá trị cùng filter dùng OR, các filter khác nhau dùng AND. Lọc event ID yêu cầu đúng nguồn Sysmon. Tokenizer giữ cả tên kỹ thuật, dotted field, đường dẫn registry và các thành phần của chúng. Glossary song ngữ bổ sung một số cụm tiếng Việt vào câu truy vấn.

BM25 tính IDF và độ dài trung bình trên tập chunk đủ điều kiện. Exact ưu tiên ID chuẩn, mã luật, cặp Sysmon/event và Zeek/field. E5 dùng mean pooling cùng tiền tố query/passage, BGE dùng CLS. Cả hai chuẩn hóa vector và kiểm dimension khi load. Backend Qdrant tìm cosine trên named vector `dense`, áp cùng bộ lọc. RRF cộng `1/(60+rank)` cho mỗi danh sách, rank bắt đầu từ 1. Sắp xếp hòa theo chunk ID và lấy tối đa hai chunk cho mỗi tài liệu. Khi truy vấn response có mã kỹ thuật, quan hệ STIX rõ nguồn có thể đưa một mitigation vào kết quả. Bộ rerank tùy chọn xếp lại tối đa 20 mục sau fusion, giữ ưu tiên exact.

Để tránh khẳng định từ điểm cosine chưa hiệu chỉnh, dense và hybrid abstain khi hoàn toàn thiếu điểm tựa exact/lexical. Một câu ngoài phạm vi vẫn có thể trùng từ thông dụng. Benchmark tách riêng khả năng abstain. Khi thiếu model/collection hoặc hết thời gian dense, trả BM25 từ đúng snapshot. Nếu kho SQL chưa sẵn sàng, trả legacy có trạng thái degraded. Hai pool giới hạn riêng cho SQL/lexical và model/vector giúp việc chờ Qdrant không giữ hết worker đọc BM25. Status lưu mode yêu cầu, mode thực, trigger, latency, số candidate và lý do fallback.

## Ranh giới giữa tri thức và bằng chứng

`create_job` chốt snapshot, signature, mode và budget ngay trong transaction tạo job. Job cũ thiếu cấu hình dùng legacy. SharedTools giữ cache và số lượt tìm của job. Query tạo từ rule ID, candidate đã có và trường nguồn nằm trong allowlist. Dữ liệu evidence tiếp tục đi qua điều kiện dataset/UTC/host/IP hiện có. Không có đường từ KB sang hàm tính risk, alert hoặc detector.

Specialist lấy bằng chứng đúng scope, áp giới hạn trình bày, rồi prefetch trước lần gọi provider đầu. Single-agent gọi một lần theo routing cũ. Correlation truy tài liệu khi có quan hệ cần diễn giải. Advisor truy tài liệu sau verify/risk và nhận các điều kiện của playbook. Ở mode offline, trace ghi lý do bỏ qua generation và report có thể gắn mapping exact đã pin. Tool bổ sung chỉ đọc; `attack_lookup` cũ vẫn phục vụ caller hiện hữu.

Khối JSON `KNOWLEDGE_CONTEXT` chứa ID, heading, excerpt, URL và revision. Ngân sách riêng giới hạn searches/chunks và số byte UTF-8 như một cận bảo thủ cho tokens. Trích đoạn có thể ngắn hơn kết quả search. Trước khi thực sự chuyển messages cho SDK, ledger ghi đúng các ref đã đưa cho vai trò đó. Trace lưu độ dài excerpt; khi nhiều vai trò nhận các độ dài khác nhau, references lưu prefix dài nhất đã gửi. Validator kiểm `knowledge_ref_ids` theo ledger riêng từng role và kiểm `evidence_ids` theo bằng chứng đã hiển thị. Claim chi tiết có thể tham chiếu tập con của assessment hoặc action. Specialist có thể sửa JSON trong ngân sách cũ. Nếu validation thất bại, advisor quay về playbook. Citation validity chỉ đo khả năng truy về một nguồn đã cấp. Entailment cần đọc phát biểu và so nội dung nguồn.

Các route read-only, lệnh demo và cách phục hồi được mô tả trong [runbook](RAG_RUNBOOK.md). Số đo của checkout này nằm trong [báo cáo đánh giá](RAG_EVALUATION.md).
