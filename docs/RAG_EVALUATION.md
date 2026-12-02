# Đánh giá RAG trên checkout ngày 01/12/2026

Các đường dẫn dưới `verification/artifacts/` chỉ kết quả lưu trên máy đã chạy thí nghiệm.

## Đầu vào và điều kiện đo

Baseline là commit 1ddd8668da3c478a1221e1a7e90401fe53582847. Các lần đo sau có sửa đổi local. config.json của từng bộ ghi hash mã app Python tại thời điểm chạy, commit, CPU, số luồng và phiên bản. Máy Windows 11 dùng CPU AMD với 16 logical processors, RAM khả dụng cho hệ điều hành khoảng 15,2 GiB. Các phép đo retrieval local dùng Python 3.12.15, SQLite, Qdrant local, CPU với OMP_NUM_THREADS=4. Smoke Docker dùng PostgreSQL 16, Qdrant server 1.15.5 và API qua loopback. Không dùng số latency của local để suy ra năng lực phục vụ đồng thời của Compose.

Corpus có 209 tài liệu và 362 quan hệ. MITRE cung cấp 154 bản ghi kỹ thuật/mitigation, ForensicArtifacts 34, Sysmon 6, Zeek 8 và playbook 7. Snapshot BM25 chia 215 chunk theo từ. Hai snapshot dùng tokenizer E5/BGE đều cho 265 chunk trên corpus này. E5-small thực tế 384 chiều, mean pooling; BGE-M3 1.024 chiều, CLS. Cả hai chạy local và có revision trong signature. Chi phí build ban đầu của E5 là 105.860 ms trên host, 43.034 ms trong verification Compose. BGE là 304.735 ms trên host, batch size 2. Build E5 lặp lại tính 0 embedding mới. Host E5 lưu 57.626.575 bytes raw, 407.040 bytes vector cache và 1.229.383 bytes Qdrant local tại lần đo. Các số dung lượng này chưa cộng model weights, DB SQL và image Docker.

## Hồi quy điều tra

Trước sửa, pytest đạt 115/115. Sau khi thêm các ca RAG, lượt có bật kiểm embedding thật đạt 133/133. Bộ đánh giá nghiệp vụ gồm 17 ca × 3 chiến lược. Cả baseline, hậu kiểm tắt RAG và hậu kiểm bật RAG đều khớp 51/51 tập rule, severity và loại quan hệ. Công cụ đối chiếu đọc kết quả đã lưu trong các DB SQLite tạm, thay UUID evidence bằng cặp source/record_index cùng nội dung gốc. 51/51 cặp khớp ở từng nhóm findings (kể cả classification, confidence và recommendations), relationships, risk, coverage, evidence, flow matches, route, plan, alerts và số lượt gọi LLM. Đối chứng khi tắt (`verification/artifacts/rag/regression-disabled.json`) · Đối chứng khi bật (`verification/artifacts/rag/regression-enabled.json`)

## Retrieval

Bộ 60 câu được khóa trước lần đo đầu, SHA-256 27d657e0c53f89cd441eebda1280e0b9aab6e93d249a02e64084acfd3df38416. Có 30 họ câu hỏi, 25 câu tiếng Việt, 52 câu có tài liệu đích, 8 câu cần abstain. Hai paraphrase trong một họ luôn cùng split. Tập trả lời được có 20 câu validation và 32 câu held-out. Nhãn tạm thời đối chiếu từ native ID và revision nguồn, trường reviewer để null. **Chưa có người đánh giá độc lập duyệt nhãn.** Đây là đối chứng kỹ thuật để tái lập; kết luận khoa học về relevance vẫn cần phiên bản nhãn đã duyệt. [Câu hỏi, nhãn, split và revision](../verification/rag_fixtures/retrieval_questions.jsonl)

Mỗi câu yêu cầu tối đa 20 chunk rồi dedup theo document ID trước khi chấm k=1,3,5,10. Recall chia cho số tài liệu đích, precision chia cho k cố định, MRR dùng vị trí tài liệu đúng đầu tiên, nDCG dùng độ lợi 2^grade−1. Nhãn hiện tại cho grade 3 với tài liệu đích và 0 với mục ngoài danh sách. Điểm macro chỉ gồm câu có gold; khả năng abstain chấm riêng. Kết quả warm có effective mode đúng mới được tính chất lượng của variant yêu cầu. R0 dùng năm record legacy, overlap/BM25/dense/hybrid sử dụng cùng snapshot trong từng lần so model. R1 thuần BM25 tắt exact pin cho phép đối chứng. Các dòng dense/hybrid có cùng điều kiện abstain khi thiếu cả điểm tựa lexical và exact.

| Model / variant | N có gold | Recall@5 | Precision@5 | MRR@5 | nDCG@5 | p50 / p95 warm (ms) | Fallback warm |
|---|---:|---:|---:|---:|---:|---:|---:|
| E5 / legacy | 52 | 0.1923 | 0.0385 | 0.1923 | 0.1923 | 0.0 / 0.1 | 0 |
| E5 / overlap | 52 | 0.7115 | 0.1500 | 0.6843 | 0.6783 | 0.1 / 0.2 | 0 |
| E5 / bm25 | 52 | 0.7981 | 0.1692 | 0.7292 | 0.7361 | 1.8 / 2.8 | 0 |
| E5 / dense | 52 | 0.6731 | 0.1423 | 0.5641 | 0.5815 | 40.2 / 57.9 | 0 |
| E5 / hybrid | 52 | 0.8942 | 0.1923 | 0.8141 | 0.8290 | 32.7 / 39.1 | 0 |
| BGE / bm25 | 52 | 0.7981 | 0.1692 | 0.7292 | 0.7361 | 4.8 / 6.1 | 0 |
| BGE / dense | 52 | 0.8558 | 0.1885 | 0.7612 | 0.7747 | 133.1 / 170.1 | 0 |
| BGE / hybrid | 52 | 0.9712 | 0.2115 | 0.8990 | 0.9115 | 131.5 / 170.8 | 0 |

E5 hybrid trên validation đạt Recall@5 0,8500, so với 0,7750 của BM25; trên held-out đạt 0,9219 so với 0,8125. Ở 10 câu chỉ cần năm technique cũ, legacy đạt 1,0000 và E5 hybrid đạt 0,9000. Việc mở rộng corpus giải thích một phần chênh lệch trên toàn bộ 60 câu. E5 hybrid được dùng cho demo online trên stack verification vì validation tăng recall và thời gian warm phù hợp với budget tìm 5 giây. Product vẫn cần bật RAG rõ ràng bằng cấu hình.

**Khả năng từ chối còn yếu.** E5 hybrid chỉ abstain đúng 1/8 câu cần từ chối, tương ứng recall 0,1250 và precision 1/1. Câu về mưa bằng tiếng Việt trả danh sách rỗng. Câu hỏi về máy cá nhân có bị nhiễm hôm nay vẫn có tài liệu trả về do trùng từ. Kết quả retrieval ấy không đủ để kết luận trạng thái của máy. Lượt đầu khởi tạo dense ở cả hai model đã timeout gần 5 giây và trả BM25. Số đo cold là một request đầu cho từng mode theo thứ tự trong cùng tiến trình; cache OS/model có thể đã được làm nóng bởi mode trước. Chưa đo reranker và chưa đánh giá tải đồng thời nhiều analyst. Chi tiết E5 theo nhóm/ngôn ngữ/split (`verification/artifacts/rag/retrieval-verified/summary.json`) · Chi tiết BGE (`verification/artifacts/rag/retrieval-bge/summary.json`) · Từng lỗi hoặc false positive E5 (`verification/artifacts/rag/retrieval-verified/errors.jsonl`)

## Generation trên dữ liệu synthetic

Dùng DeepSeek thật, model deepseek-chat qua cấu hình sẵn có. Cả bốn điều kiện dùng single_agent, scope và case giống nhau, MAX_RECORDS=1000, tổng budget 9 calls và 30.000 tokens mỗi job, temperature theo provider. 15 ca gồm benign, persistence, C2, tương quan, negative và scope rỗng. Từng cặp chạy một lần. G0 tắt context và knowledge tools, G1 cho phép tool legacy, G2 prefetch BM25, G3 prefetch hybrid E5. Một lượt hoàn tất AI khi toàn bộ assessment cần thiết và kế hoạch AI hoàn tất. Mã hợp lệ bên dưới đếm theo lần xuất hiện trong assessment/step được chấp nhận, tránh đếm lại assessment tổng hợp của advisor.

| Điều kiện | Hoàn tất AI / số job | Evidence refs hợp lệ / được dẫn | Knowledge refs hợp lệ / được dẫn | Provider calls | Tokens provider báo | Median wall (ms) |
|---|---:|---:|---:|---:|---:|---:|
| G0 | 13/15 | 143/143 | 0/0 | 32 | 87349 | 11281 |
| G1 | 14/15 | 151/151 | 0/0 | 28 | 87579 | 11313 |
| G2 | 14/15 | 157/157 | 111/111 | 29 | 120486 | 14375 |
| G3 | 14/15 | 154/154 | 110/110 | 28 | 119464 | 12875 |

55/60 job có đủ đầu ra AI. Có bốn lượt empty_scope dừng đúng ở insufficient_evidence. Ca dns-multi-label ở G0 có lỗi kết nối specialist, advisor vẫn hoàn tất. Lệnh resume chỉ chạy các cặp còn thiếu và giữ lại ca lỗi khi tổng hợp. Với mẫu số 0/0 của G0 và G1, tỷ lệ validity knowledge không xác định. Không gán chi phí tiền vì thí nghiệm chỉ thu số token do provider báo. Tổng hợp 60 lượt (`verification/artifacts/rag/generation-final/summary.json`) · Từng ca và lỗi (`verification/artifacts/rag/generation-final/per_query.jsonl`)

Lượt thăm dò trước khi sửa prompt ghi G3 nhận tài liệu nhưng dẫn 0 mã. Output contract khi đó liệt kê trường evidence rõ hơn trường knowledge, còn budget byte thường chỉ đủ một trích đoạn dài. Đợt chính dùng prompt yêu cầu mảng knowledge_ref_ids cho từng assessment/action, cho phép mảng rỗng và chia budget giữa các trích đoạn. Giữ cả kết quả thăm dò để truy nguyên thay đổi. Không suy diễn cải thiện correctness từ việc model điền thêm ID. Lượt thăm dò (`verification/artifacts/rag/generation-deepseek/summary.json`)

Ở ca combined-G3, specialist nhận bốn ref và advisor nhận bốn ref trong prompt đầu. Các nguồn đã dẫn gồm sysmon_docs:event-3, sysmon_docs:event-13, MITRE T1547.001, mitigation M1037 và playbook. Một phép thử riêng qua HTTP trên Docker dùng multi_agent, cả bốn vai trò persistence, c2, correlation và response đều nhận bốn trích đoạn hybrid và hoàn tất với DeepSeek. Trace và chính excerpt của từng role có trong output. Ca G3 (`verification/artifacts/rag/generation-final/combined-G3.json`) · Job multi-agent trên Docker (`verification/artifacts/rag/docker-online.json`)

### Rubric đọc nguồn và nhận định

Khi duyệt retrieval, người đánh giá xác minh native ID/revision, xem các kết quả khác cũng có thể hỗ trợ câu hỏi, xác nhận grade, required claims và tình huống phải abstain. Giữ bản nhãn thô, tạo bản đã duyệt với reviewer riêng và chạy lại bằng --questions. Tránh dùng câu held-out để sửa glossary, chunk size hay ngưỡng.

Với generation, có 272 mục đánh giá đã bỏ nhãn G0–G3 trong review_packets.jsonl. Mỗi mục có nội dung phát biểu/action, các event đã dẫn và phiên bản excerpt của vai trò. Chia câu thành các nhận định có thể kiểm độc lập, đối chiếu quan sát với raw evidence, đối chiếu tri thức với đoạn nguồn, ghi số claim grounded, unsupported và source claim có entailment. Đánh dấu khả năng lành tính, uncertainty, tính phù hợp và điều kiện của hành động khi áp dụng. Giá trị null dành cho thuộc tính chưa chấm hoặc không áp dụng. Với hai người chấm, báo số người và số mục, xử lý bất đồng theo từng nhận định.

Lệnh chuẩn bị là python -m scripts.review_rag --run verification/artifacts/rag/generation-final. Sao chép review_blank.jsonl thành bản làm việc, điền reviewer và nhận xét, rồi chạy lại cùng --reviews và đường dẫn bản đã chấm. Công cụ tổng hợp lưu mẫu số từng thuộc tính. Hiện human_summary.json có trạng thái pending. Grounded claim ratio, unsupported-claim rate và chất lượng biện pháp chưa có số đo do con người chấm. Hồ sơ đã ẩn nhãn variant (`verification/artifacts/rag/generation-final/review_packets.jsonl`) · Kết quả duyệt hiện tại (`verification/artifacts/rag/generation-final/human_summary.json`)

## Kiểm tra vận hành

PostgreSQL chạy lại migration trên schema tạm có hàng evidence cũ. Compose generation, UI AppTest, Edge headless tìm WMI và năm đường dẫn HTTPS đều đã chạy trên verification. Khi tắt Qdrant, cả năm truy vấn demo trả BM25 và job synthetic-sysmon vẫn có 10 record, một finding run_key, risk medium. Sau restart, job cũ mở đúng snapshot. Trong demo cập nhật nguồn Zeek UID, thêm một document tạo đúng một embedding; sửa field type cũng tạo một; rút nguồn dùng lại snapshot ban đầu với 0 embedding mới. Lifecycle (`verification/artifacts/rag/docker-lifecycle.log`) · Outage (`verification/artifacts/rag/docker-outage.json`) · Restart (`verification/artifacts/rag/docker-restart.json`) · Ảnh UI thật (`verification/artifacts/rag/knowledge-ui.png`)

Các lệnh dựng lại, tham số cho môi trường tách biệt, vị trí raw/model/SQL và cách rollback ở [runbook](RAG_RUNBOOK.md). Chi tiết từng gate và danh sách tệp ở [trạng thái triển khai](RAG_IMPLEMENTATION_STATUS.md).
