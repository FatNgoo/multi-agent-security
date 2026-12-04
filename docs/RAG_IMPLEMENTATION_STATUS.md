# Nhật ký triển khai RAG

Các đường dẫn dưới `verification/artifacts/` chỉ kết quả lưu trên máy đã chạy thí nghiệm.

## A0 · DONE

Checkout `semi-final`, commit `1ddd8668da3c478a1221e1a7e90401fe53582847`. Không tìm thấy AGENTS.md. Spec và sổ tay Markdown nằm trong `docs/`, thư mục này đang bị ignore bởi thay đổi .gitignore có sẵn. Các tệp tài liệu mới được giao trong workspace. Audit đối chiếu attack.lookup (5 bản ghi), SharedTools.conditions/events, các node LangGraph, create_job/run_claimed_job, hai API report và hai Compose. DB kiểm thử pytest và evaluate dùng hai thư mục SQLite tạm độc lập. Baseline HTTP dùng cổng 18000, kiểm environment trước khi ghi.

| Lệnh trong verification (Python từ .venv, PYTHONPATH=../product) | Exit | Kết quả, đường dẫn tương đối verification/artifacts/rag |
|---|---:|---|
| python -m pytest -q | 0 | 115 passed, baseline-pytest.log |
| python -m scripts.evaluate --mode offline --runs 1 --output artifacts/rag/baseline-offline.json | 0 | 51/51 rules, severity, relationships, median 29.465 ms, baseline-offline.json |
| docker desktop start --detach | 0 | Docker ban đầu tắt. Docker Desktop tự khởi động lại container có restart policy khi lên, gồm cả container product cũ. Chỉ thao tác Compose trên verification. |

## A1 · DONE

Đã thêm `product/knowledge/{sources.yaml,sources.lock.json,curated/links.yaml}`, schema, bảng knowledge và ingestion trong `app/rag`. Migration tạo bảng riêng qua SQLAlchemy metadata. GitHub đã trả commit thực cho ATT&CK và ForensicArtifacts. Tài liệu Sysmon/Zeek được khóa theo SHA-256, playbook theo file của commit A0. Raw nằm ngoài Git. Chạy sync resolve, dry-run và build trên SQLite verification, exit 0. `a1-pinned.log` ghi snapshot BM25 `b3f30632…`, 209 tài liệu, 215 chunk và 362 quan hệ. `baseline-health.json`, `baseline-legacy.json` ghi health PostgreSQL và kết quả lookup cũ ở cổng 18000.

## A2 · DONE

Đã thêm repository, lexical/BM25 theo tập đủ điều kiện, exact, adapter Qdrant cosine, RRF, CLI quản trị và fallback. Trên CPU verification dùng E5-small revision `614241f6…`, 384 chiều, mean pooling, chuẩn hóa, tiền tố query/passage. Chế độ mặc định của cấu hình model vẫn là BGE-M3. `a2-dense-build.log` ghi 265 vector thật trong Qdrant local, 105860 ms; ingest lại cùng snapshot `d22685a8…` chỉ kiểm lại index, 0 embedding mới. Exit 0. Đã sửa đóng client local khi Python thoát sau khi log đầu tiên có cảnh báo destructor. Lệnh smoke và truy vấn được lưu trong runbook. Rerank tùy chọn, mặc định tắt.

## A3 · DONE

`create_job` chốt snapshot cùng cấu hình truy xuất. SharedTools giữ budget/cache/ledger theo job. Specialist, correlation, single-agent và advisor nhận prefetch ở lượt đầu khi có evidence/đủ budget. Report giữ bằng chứng, candidate cũ, mapping chính xác theo snapshot và nguồn đã gửi. Sửa schema của output đồng bộ để FastAPI không bỏ trường knowledge. Lệnh `python -m pytest -q tests/test_rag_agents.py tests/test_provider.py tests/test_response_plan.py` trong verification, exit 0, 19 passed (`a3-tests.log`). Fake SDK kiểm payload thật, valid/invalid ID, trace role, số lượt và fallback về playbook.

## A4 · DONE

Đã thêm các route chỉ đọc, hiển thị nguồn trong Streamlit, xuất JSON/Markdown, Compose profile `rag`, volume và build CPU tùy chọn. Verification Compose `config --quiet`, build, up, model prepare, ingest dry-run/hybrid, migration và UI smoke exit 0. Docker index 265 vector bằng model thật trong 43034 ms (`docker-index.log`). Fetch lại HTML Sysmon trên mạng trả bytes khác lock, CLI dừng đúng ở hash mismatch (exit 1, `docker-sync.log`). Chuyển bản raw đã xác minh ở A1 vào volume verification và sync lại lock offline (exit 0, `docker-sync-pinned.log`).

Demo ready/outage/restart dùng `scripts.check_rag_stack`. Lượt outage đầu cho thấy dense timeout có thể chiếm slot đọc SQL; đã tách pool rồi chạy lại đạt. `docker-{ready,outage,restart}.json` ghi effective hybrid/BM25/hybrid, job đã lưu, 10 hàng Sysmon, run_key medium và khôi phục history. `postgres-migration.log` và `ui-check.json` ghi smoke PostgreSQL và Streamlit. Chỉ API/UI bind 127.0.0.1, Qdrant và PostgreSQL chỉ trong network riêng của Compose.

## A5 · BLOCKED ở bước duyệt khoa học

Đã chạy toàn bộ benchmark tự động và provider thật. Phần còn thiếu là kiểm duyệt độc lập của con người đối với relevance, entailment và độ phù hợp của hành động. Không có bộ nhãn RAG đã được người đánh giá duyệt trong checkout đầu vào. File câu hỏi có 60 câu thuộc 30 họ, SHA-256 trước lần đo đầu là 27d657e0c53f89cd441eebda1280e0b9aab6e93d249a02e64084acfd3df38416. Grade/revision được đối chiếu tài liệu, người duyệt đang để trống. Đã tạo 272 mục review kèm nguồn và evidence. Trường chưa chấm mang giá trị null.

Các lệnh dưới đây dùng Python của .venv, working directory và môi trường như RAG_RUNBOOK.md. Đường dẫn artifact tính từ verification/artifacts/rag.

| Lệnh hoặc phép kiểm | Exit | Evidence và kết quả |
|---|---:|---|
| python -m pytest -q -rs (verification) | 0 | final-default-pytest.log, 132 passed, 1 skipped do chưa yêu cầu model thật |
| RAG_VERIFY_REAL=1, python -m pytest -q verification | 0 | final-real-pytest.log, 133 passed trong 23,23 giây, 0 failed/skip |
| scripts.evaluate --mode offline --runs 1, tắt RAG và bật với --knowledge-db | 0 | post-offline.json, post-enabled.json, mỗi cấu hình 51/51 rules, severity và quan hệ |
| scripts.compare_rag_regression trên từng kết quả so baseline | 0 | regression-disabled.json, regression-enabled.json, 51/51 khớp cho mỗi nhóm, bao gồm raw, normalized, candidate, playbook, risk, coverage và alert |
| app.rag.cli model prepare --allow-network và ingest --mode hybrid cho BGE | 0 | bge-prepare.log, bge-index.log, 1.024 chiều, 265 vector, snapshot 22272ba8… trong DB riêng |
| scripts.evaluate_rag --suite retrieval | 0 | retrieval-verified/ 300 hàng E5 bao gồm R0/overlap/R1/R2/R3, retrieval-bge/ 180 hàng BM25/dense/hybrid BGE. Mỗi thư mục có config, per_query, summary, errors và report |
| scripts.evaluate_rag --suite generation --provider deepseek, sau đó --resume | 0 sau resume | generation-final/ gồm 60 cặp ca–variant. 55 hoàn tất AI, 4 scope rỗng, 1 lỗi kết nối specialist. G2 111/111 và G3 110/110 knowledge refs hợp lệ trong output được chấp nhận |
| scripts.review_rag tạo review packet và kiểm form chưa chấm | 0 | generation-final/review_packets.jsonl, review_blank.jsonl, human_summary.json ghi pending |
| scripts.check_rag_online --provider deepseek qua HTTP verification | 0 | docker-online.json, multi_agent, đủ 4 role prefetch hybrid, 4 đoạn mỗi role, 4 assessment hoàn tất |
| scripts.check_rag_lifecycle trong API verification | 0 | docker-lifecycle.log, publish một đoạn nguồn Zeek thật; thêm 1 embedding, sửa 1 embedding, rút nguồn 0, mở lại version cũ rồi restore |
| app.rag.cli rebuild --mode hybrid và rollback --snapshot-id d22685… | 0 | docker-rebuild-index.json, rebuild collection dùng 0 embedding mới; docker-rollback.json xác nhận pointer gốc |
| scripts.check_ui, Edge headless qua cổng 18501, scripts.check_rag_stack | 0 | ui-final.json, browser-smoke.json, knowledge-ui.png, docker-delivery.json. Cả UI và báo cáo lịch sử truy được |
| Migration PostgreSQL cũ, dry-run ở URL SQLite mới | 0 | postgres-migration-final.log, dry-run.json. Dry-run chưa tạo file DB đích |
| Compose build/up ở project verification, config --quiet ở cả hai project | 0 | docker-delivery-build.log, docker-handoff-build.log, docker-status.json và compose-isolation.json |

**Các sự cố đã đối chiếu.** Sync HTML Sysmon thay đổi byte được phục hồi bằng raw có đúng SHA. Outage Qdrant ban đầu lộ tranh chấp slot với BM25, đã tách pool SQL và vector. Một cold read Qdrant local có thể trùng thời điểm mở client, đã khóa khởi tạo client và chạy lại 300 dòng có 0 fallback warm. Cold start dense vẫn có thể chủ động hạ về BM25 khi quá 5 giây. Generation lần đầu ít dẫn nguồn nên đã chỉnh schema/prompt và phân bổ dung lượng trích đoạn. Vẫn giữ kết quả thăm dò ở generation-deepseek/. Khi gặp một lỗi mạng ở đợt chính, harness lưu cặp đã chạy và tiếp tục những cặp còn thiếu, giữ nguyên ca lỗi trong mẫu số.

**Quyết định bàn giao.** Verification đang chạy hybrid E5. Cấu hình mặc định trong file vẫn cho phép dùng image nhẹ và BM25. BGE-M3 được đo riêng trên host. Reranker là nhánh tùy chọn, chưa có kết quả R4. Kho raw/weights/DB và mọi dataset demo thuộc verification. Khi Docker Desktop được bật ở A0, restart policy cũng khởi động các container product đã có. Các lệnh dựng/nạp/rollback/điều tra chỉ nhắm verification. Danh sách mapping thật, giới hạn no-answer 1/8 và cách chấm thủ công nằm ở [báo cáo đánh giá](RAG_EVALUATION.md).

Lượt demo cuối cùng mở lại job cũ và tìm thành công “Windows Registry Run Keys” bằng hybrid. Kết quả có technique T1547.001, mitigation M1024 và artifact WindowsRunKeys với locator. Edge hiển thị WMI cùng năm đường dẫn nguồn và nhãn *knowledge only*. Sổ tay HTML mở offline với 31 bảng, sơ đồ SVG nhúng và toàn bộ liên kết mục lục trỏ đúng mục. Truy vấn Run Keys (`verification/artifacts/rag/docker-registry-example.json`) · Trạng thái demo (`verification/artifacts/rag/docker-delivery.json`) · Cổng và volume của hai stack (`verification/artifacts/rag/compose-isolation.json`)

## Danh sách tệp sửa và thêm

Danh sách lấy từ working tree so với commit A0, gồm tệp mới chưa commit. .gitignore đã có sửa đổi trước phiên. Phần bổ sung của phiên này giữ cache ngoài Git và mở ngoại lệ hẹp cho các tài liệu được bàn giao. Các artifact đo, weights, snapshot raw và secret không nằm trong danh sách mã nguồn.

Tổng cộng 66 tệp.

### Tài liệu và cấu hình gốc

- [.gitignore](../.gitignore)
- [README.md](../README.md)
- [docs/RAG_ARCHITECTURE.md](../docs/RAG_ARCHITECTURE.md)
- [docs/RAG_EVALUATION.md](../docs/RAG_EVALUATION.md)
- [docs/RAG_IMPLEMENTATION_STATUS.md](../docs/RAG_IMPLEMENTATION_STATUS.md)
- [docs/RAG_RUNBOOK.md](../docs/RAG_RUNBOOK.md)
- [docs/SO_TAY_KY_THUAT_TOAN_BO_DO_AN.html](../docs/SO_TAY_KY_THUAT_TOAN_BO_DO_AN.html)
- [docs/SO_TAY_KY_THUAT_TOAN_BO_DO_AN.md](../docs/SO_TAY_KY_THUAT_TOAN_BO_DO_AN.md)

### Product · kho tri thức và nguồn

- [product/app/rag/__init__.py](../product/app/rag/__init__.py)
- [product/app/rag/api.py](../product/app/rag/api.py)
- [product/app/rag/cli.py](../product/app/rag/cli.py)
- [product/app/rag/context.py](../product/app/rag/context.py)
- [product/app/rag/ingestion/__init__.py](../product/app/rag/ingestion/__init__.py)
- [product/app/rag/ingestion/parsers.py](../product/app/rag/ingestion/parsers.py)
- [product/app/rag/ingestion/publish.py](../product/app/rag/ingestion/publish.py)
- [product/app/rag/ingestion/sources.py](../product/app/rag/ingestion/sources.py)
- [product/app/rag/repository.py](../product/app/rag/repository.py)
- [product/app/rag/retrieval/__init__.py](../product/app/rag/retrieval/__init__.py)
- [product/app/rag/retrieval/dense.py](../product/app/rag/retrieval/dense.py)
- [product/app/rag/retrieval/lexical.py](../product/app/rag/retrieval/lexical.py)
- [product/app/rag/schemas.py](../product/app/rag/schemas.py)
- [product/app/rag/service.py](../product/app/rag/service.py)
- [product/app/rag/tables.py](../product/app/rag/tables.py)
- [product/knowledge/README.md](../product/knowledge/README.md)
- [product/knowledge/curated/links.yaml](../product/knowledge/curated/links.yaml)
- [product/knowledge/sources.lock.json](../product/knowledge/sources.lock.json)
- [product/knowledge/sources.yaml](../product/knowledge/sources.yaml)

### Product · tích hợp, giao diện và Docker

- [product/.dockerignore](../product/.dockerignore)
- [product/.env.example](../product/.env.example)
- [product/Dockerfile](../product/Dockerfile)
- [product/app/agents/provider_runtime.py](../product/app/agents/provider_runtime.py)
- [product/app/agents/response_agent.py](../product/app/agents/response_agent.py)
- [product/app/agents/specialists.py](../product/app/agents/specialists.py)
- [product/app/config.py](../product/app/config.py)
- [product/app/db/migrations.py](../product/app/db/migrations.py)
- [product/app/main.py](../product/app/main.py)
- [product/app/schemas/domain.py](../product/app/schemas/domain.py)
- [product/app/schemas/investigation.py](../product/app/schemas/investigation.py)
- [product/app/services/investigations.py](../product/app/services/investigations.py)
- [product/app/services/reports.py](../product/app/services/reports.py)
- [product/app/services/workflow.py](../product/app/services/workflow.py)
- [product/app/tools/shared.py](../product/app/tools/shared.py)
- [product/compose.yaml](../product/compose.yaml)
- [product/frontend/Dockerfile](../product/frontend/Dockerfile)
- [product/frontend/app.py](../product/frontend/app.py)
- [product/frontend/knowledge_ui.py](../product/frontend/knowledge_ui.py)
- [product/requirements-dense.txt](../product/requirements-dense.txt)
- [product/requirements.txt](../product/requirements.txt)

### Verification · bộ đo, fixture và test

- [verification/compose.yaml](../verification/compose.yaml)
- [verification/pytest.ini](../verification/pytest.ini)
- [verification/rag_fixtures/reference.yaml](../verification/rag_fixtures/reference.yaml)
- [verification/rag_fixtures/retrieval_questions.jsonl](../verification/rag_fixtures/retrieval_questions.jsonl)
- [verification/scripts/check_postgres_migration.py](../verification/scripts/check_postgres_migration.py)
- [verification/scripts/check_rag_lifecycle.py](../verification/scripts/check_rag_lifecycle.py)
- [verification/scripts/check_rag_online.py](../verification/scripts/check_rag_online.py)
- [verification/scripts/check_rag_stack.py](../verification/scripts/check_rag_stack.py)
- [verification/scripts/check_ui.py](../verification/scripts/check_ui.py)
- [verification/scripts/compare_rag_regression.py](../verification/scripts/compare_rag_regression.py)
- [verification/scripts/evaluate.py](../verification/scripts/evaluate.py)
- [verification/scripts/evaluate_rag.py](../verification/scripts/evaluate_rag.py)
- [verification/scripts/rag_generation.py](../verification/scripts/rag_generation.py)
- [verification/scripts/review_rag.py](../verification/scripts/review_rag.py)
- [verification/tests/conftest.py](../verification/tests/conftest.py)
- [verification/tests/test_rag_agents.py](../verification/tests/test_rag_agents.py)
- [verification/tests/test_rag_context.py](../verification/tests/test_rag_context.py)
- [verification/tests/test_rag_foundation.py](../verification/tests/test_rag_foundation.py)
