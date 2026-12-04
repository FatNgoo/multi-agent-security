# Vận hành kho tri thức và tái hiện demo

## Verification trên Windows

Các lệnh PowerShell dưới đây chạy ở thư mục gốc repository. `product/.env` đã có trên máy kiểm chứng. Trên checkout mới, tạo file từ `.env.example` nếu chưa tồn tại và đặt mật khẩu PostgreSQL cho môi trường của bạn. Biến `VERIFICATION_*` chỉ điều khiển cấu hình verification. Profile `rag` thêm Qdrant; API và UI giữ cổng loopback 18000 và 18501. Image API nhẹ cài các thư viện lexical/parser và Qdrant client. Build arg dense thêm Torch CPU 2.8.0 và Sentence Transformers 5.1.2. Model chuẩn bị bằng lệnh riêng.

```powershell
$env:VERIFICATION_RAG_INSTALL_DENSE='1'
$env:VERIFICATION_RAG_ENABLED='true'
$env:VERIFICATION_RAG_MODE='bm25'
$dc=@('compose','--env-file','product/.env','-f','verification/compose.yaml','--profile','rag')
docker @dc config --quiet
docker @dc up -d --build
$api='http://127.0.0.1:18000'
if ((Invoke-RestMethod "$api/health").environment -ne 'verification') { throw 'Sai deployment' }
docker @dc exec -T api python -m app.rag.cli sources list
docker @dc exec -T api python -m app.rag.cli model prepare --allow-network
```

**Tái hiện đúng bản đã đo trên máy này.** Thư mục raw của A1 ở `verification/artifacts/rag/data/raw`. Mỗi tên tệp là SHA-256. CLI kiểm lại từng byte theo lock trước khi ingest. Docker đã tải được hai nguồn Git đúng commit. HTML Sysmon tải lại qua Docker khác digest của bản A1, nên lần sync online dừng với `snapshot_hash_mismatch`. Để dùng nguyên bản đã đo, đã chạy đường offline dưới đây.

```powershell
docker @dc cp verification/artifacts/rag/data/raw/. api:/app/knowledge-data/raw
docker @dc exec -T api python -m app.rag.cli sync --all-enabled
docker @dc exec -T api python -m app.rag.cli ingest --dry-run
docker @dc exec -T api python -m app.rag.cli ingest --mode hybrid
docker @dc exec -T api python -m app.rag.cli status
Invoke-RestMethod "$api/api/v1/knowledge?query=registry%20autorun"
Invoke-RestMethod "$api/api/v1/knowledge/status"
```

**Tạo kho trên checkout chưa có raw.** Thử `docker @dc exec -T api python -m app.rag.cli sync --all-enabled --allow-network` để phát lại lock. Nếu upstream đã đổi, maintainer có thể đối chiếu bản mới rồi chạy `sync --resolve --allow-network --source sysmon_docs` cho nguồn thay đổi hoặc `sync --resolve --allow-network --all-enabled` để chủ đích lấy một đợt mới. Giữ lock trong volume và raw cùng nhau. Xuất lock đã kiểm bằng `docker @dc cp api:/app/knowledge-data/sources.lock.json ./sources.reviewed.lock.json`. Snapshot mới cần đo lại nếu dùng cho báo cáo. Dữ liệu tạm, model và corpus đầy đủ nằm ngoài Git.

**Đường nhẹ bằng BM25.** `ingest --mode bm25` chạy sau sync trên image mặc định, chỉ yêu cầu DB SQL. Bật `RAG_ENABLED` cho caller search mới. Khi muốn chuyển một hệ đang có sang dense, chuẩn bị đúng model, mở profile Qdrant rồi ingest hybrid. Docker verification mặc định dùng E5-small revision `614241f6…`. Cấu hình model mặc định của product là BGE-M3 revision `5617a9f6…`. Hai chữ ký có dimension và pooling khác nhau.

## Demo qua API hoặc Streamlit

```powershell
$search=@{query='Sysmon Event ID 13';mode='hybrid';top_k=5;filters=@{log_sources=@('sysmon');event_ids=@(13)}} | ConvertTo-Json -Depth 5
Invoke-RestMethod -Method Post -ContentType 'application/json; charset=utf-8' -Uri "$api/api/v1/knowledge/search" -Body ([Text.Encoding]::UTF8.GetBytes($search))
$py='.\.venv\Scripts\python.exe'
$env:PYTHONPATH='product;verification'
$env:PYTHONIOENCODING='utf-8'
& $py -m scripts.check_rag_stack --output verification/artifacts/rag/docker-ready.json
& $py -m scripts.seed_demo --output verification/artifacts/rag/ui-seed.json
& $py -m scripts.check_ui --result verification/artifacts/rag/ui-seed.json --output verification/artifacts/rag/ui-check.json
```

Trong **Theo dõi → Kho tri thức/RAG**, nhập `T1547.001`, `khóa tự chạy Windows`, `WMI` hoặc `Zeek conn.log`, chọn bộ lọc và bấm **Tìm tài liệu**. Mở URL ở đúng locator và kiểm revision. **Tra cứu ATT&CK** vẫn dùng API legacy. Trong **Phân tích → Báo cáo → Nguồn tri thức của cuộc điều tra**, mở excerpt đã gửi, trạng thái cited và trace từng vai trò. ID của log mở lại qua `GET /api/v1/evidence/{id}`. Hai loại ID dùng cho hai phép kiểm độc lập.

`scripts.check_rag_stack` xác minh environment, preview tệp synthetic-sysmon, upload/reuse, lấy UTC từ nội dung thật, điều tra offline, kiểm rule/risk, exact mapping, status và năm query. `scripts.seed_demo` dùng ca kết hợp Sysmon và Zeek mô phỏng. Lệnh AppTest kiểm nhập phạm vi, job mới, review, alert và đọc lại báo cáo qua API.

Để chạy demo online đã kiểm trên cả bốn vai trò, đặt mode cho riêng container verification rồi gửi đúng ca synthetic kết hợp. Lệnh dùng key DeepSeek từ cấu hình sẵn có. Stack bàn giao đang chạy ở cấu hình hybrid với snapshot E5, cổng 18501/18000.

```powershell
$env:VERIFICATION_RAG_MODE='hybrid'
docker @dc up -d --build --no-deps api frontend
& $py -m scripts.check_rag_online --provider deepseek --output verification/artifacts/rag/docker-online.json
```

## Thêm nguồn, kiểm version và rollback

1. Chọn nguồn được phép sử dụng. Thêm mục vào registry với ID bền vững, canonical URL, parser, danh sách file, license và chính sách chọn lọc.
2. Với tài liệu nội bộ ngắn, đặt YAML dưới `product/knowledge/curated/`. Parser `custom_sections` nhận lần lượt các document có `id`, `title`, `body`. Registry cần `local: true`, URL HTTPS của nguồn được duyệt và file tương đối. Một quan hệ chưa được xác nhận có thể ghi trong `curated/links.yaml` với `mapping_status: candidate`.
3. Cập nhật image chứa registry, resolve đúng source, xem lock và dry-run. Ingest thành snapshot mới. Tài liệu không đổi dùng lại chunk và vector. Khi bỏ nguồn, tắt entry, ingest lại và kiểm membership. Bản lịch sử vẫn có thể mở theo snapshot/version.
4. Để diễn tập bằng tài liệu thật, script bên dưới lấy field UID từ record Zeek đã pin, thêm một trích đoạn, bổ sung kiểu trường, rút nguồn rồi thử rollback. Nó dùng manifest tạm và khôi phục pointer gốc trong verification.

```powershell
Get-Content -Raw -Encoding utf8 verification/scripts/check_rag_lifecycle.py | docker @dc exec -T api python -
$original=(Invoke-RestMethod "$api/api/v1/knowledge/status").active_snapshot
docker @dc exec -T api python -m app.rag.cli rebuild --mode hybrid
docker @dc exec -T api python -m app.rag.cli rollback --snapshot-id $original
```

`rebuild` tạo một collection mới dù cùng chữ ký, hữu ích khi index vật lý bị hỏng. Rollback chỉ nhận snapshot ready đang lưu trong SQL. Backup DB, knowledge-data (raw, lock, vector cache), Qdrant và model revision cùng nhau. Khi có staging dang dở, dùng biên nhận `knowledge_builds.collection` và các snapshot ready để đối chiếu trước khi dọn bằng công cụ quản trị Qdrant. Triển khai không tự xóa snapshot lịch sử.

## Kiểm mất vector và restart

```powershell
docker @dc stop qdrant
try {
    & $py -m scripts.check_rag_stack --stage outage --baseline verification/artifacts/rag/docker-ready.json --output verification/artifacts/rag/docker-outage.json
} finally {
    docker @dc start qdrant
}
docker @dc restart api
# Chờ /health trả environment verification rồi chạy lại.
& $py -m scripts.check_rag_stack --stage restart --baseline verification/artifacts/rag/docker-ready.json --output verification/artifacts/rag/docker-restart.json
Get-Content -Raw -Encoding utf8 verification/scripts/check_postgres_migration.py | docker @dc exec -T api python -
```

| Hiện tượng | Cách đối chiếu |
|---|---|
| snapshot_not_ready | Xem last_build, lock và counts. Ingest BM25 từ raw đã kiểm để khởi động lexical. |
| embedding_unavailable | Kiểm đúng revision, thư mục cache, pooling/dimension và image có dense dependencies. Model prepare cần quyền tải rõ ràng. |
| vector_unavailable / retrieval_timeout | Kiểm service ở đúng Compose project, named volume, collection và timeout. Lượt đầu có thể đang nạp model CPU; truy vấn warm có số đo riêng. |
| invalid_filter | Xem HTTP 422, bộ lọc theo allowlist. Với event ID, gửi đúng log_sources gồm sysmon. |
| no_relevant_knowledge | Kiểm tập eligible, nguồn đã bật, ngôn ngữ và trường kỹ thuật trong câu hỏi. |
| invalid_knowledge_reference | So cited ref với injected_refs của đúng vai trò. Xem excerpt_chars để khôi phục đúng đoạn đã gửi. |
| Job cũ không có knowledge | Mở JSON/Markdown đã lưu. Việc đọc lịch sử dùng chính kết quả job. |

## Kiểm thử và benchmark cục bộ

Dùng Python 3.12 và venv của dự án. `verification/requirements.txt` kéo các dependency sản phẩm/UI. Với CPU dense, cài torch wheel CPU rồi `product/requirements-dense.txt`. Trên máy này dùng uv để cài vào `.venv`; hai lệnh tương đương là `uv pip install --python .venv/Scripts/python.exe 'torch==2.8.0+cpu' --index https://download.pytorch.org/whl/cpu` và `uv pip install --python .venv/Scripts/python.exe -r product/requirements-dense.txt`.

```powershell
$ragDir=(Resolve-Path verification/artifacts/rag).Path.Replace('\','/')
$env:DATABASE_URL="sqlite:///$ragDir/knowledge.db"
$env:DEPLOYMENT_ENVIRONMENT='verification'
$env:RAG_KNOWLEDGE_DIR="$ragDir/data"
$env:RAG_MODEL_CACHE="$ragDir/models"
$env:RAG_QDRANT_URL='local'
$env:RAG_EMBEDDING_MODEL='intfloat/multilingual-e5-small'
$env:RAG_EMBEDDING_REVISION='614241f622f53c4eeff9890bdc4f31cfecc418b3'
$env:RAG_ENABLED='true'
$env:RAG_MODE='bm25'
$env:WORKER_ENABLED='false'
$env:OMP_NUM_THREADS='4'
& $py -m app.rag.cli sources list
& $py -m app.rag.cli ingest --mode hybrid
& $py -m scripts.evaluate_rag --suite retrieval --modes legacy,overlap,bm25,dense,hybrid --output verification/artifacts/rag/retrieval
& $py -m scripts.evaluate_rag --suite generation --provider deepseek --output verification/artifacts/rag/generation
& $py -m scripts.evaluate --mode offline --runs 1 --knowledge-db verification/artifacts/rag/knowledge.db --output verification/artifacts/rag/post-enabled.json
& $py -m scripts.compare_rag_regression --baseline verification/artifacts/rag/baseline-offline.json --after verification/artifacts/rag/post-enabled.json --output verification/artifacts/rag/regression-enabled.json
Push-Location verification
..\.venv\Scripts\python.exe -m pytest -q
Pop-Location
$env:RAG_VERIFY_REAL='1'
& $py -m pytest -q verification
```

Benchmark generation chỉ gửi các ca mô phỏng của dự án đến provider đã chọn. Output được lưu theo từng ca. Khi gián đoạn, `--resume` chạy các cặp còn thiếu sau khi kiểm cấu hình, mã triển khai và snapshot. Mỗi tiến trình dùng Qdrant local cần thư mục index riêng. Qdrant server của Compose hỗ trợ nhiều client. Trên máy mới, tạo thư mục artifacts trước khi Resolve-Path, thu raw bằng CLI sync và chạy `model prepare --allow-network` cho model cục bộ trước khi ingest.
