# Điều tra Persistence và Command & Control từ log Sysmon và Zeek

Ứng dụng giúp người phân tích đối chiếu dấu vết trên máy Windows với lưu lượng mạng. Bạn nhập log, chọn phạm vi điều tra và lần từ một nhận định về đúng bản ghi gốc. Kết quả gồm mức ưu tiên, bằng chứng, giới hạn của nhận định và biện pháp xử lý đề xuất.

Backend dùng FastAPI và LangGraph, giao diện dùng Streamlit. Chế độ **Offline** chạy bằng luật và thống kê ngay trên máy. Nếu chọn **Gemini** hoặc **DeepSeek**, backend gửi phần bằng chứng liên quan đến nhà cung cấp đã chọn và cần API key tương ứng trong `product/.env`.

## Chạy lần đầu bằng Docker

Từ thư mục gốc của bản clone, chạy Docker Compose v2.24 trở lên.

```powershell
docker compose -f product/compose.yaml up -d --build
```

Mở [giao diện điều tra](http://localhost:8501), chọn **Kho tri thức** và tìm **Sysmon Event ID 13**. Lần đầu API tự nạp 209 tài liệu từ 5 nguồn vào PostgreSQL. Kiểm tra mã snapshot, số tài liệu và trạng thái `lexical: ready` tại [trạng thái kho](http://localhost:8000/api/v1/knowledge/status). Docker cần mạng để tải image và dependency khi build lần đầu. Việc nạp và tra cứu bộ BM25 chạy cục bộ.

Chế độ mặc định là Offline. Để dùng Gemini hoặc DeepSeek, sao chép `product/.env.example` thành `product/.env`, điền khóa của bạn rồi chạy lại lệnh Compose. Bản cài mới tạo mật khẩu riêng trong volume `db-auth`. Giữ `POSTGRES_PASSWORD` trống khi dùng mật khẩu tự sinh. Với bản cài đã dùng mật khẩu riêng, tiếp tục dùng giá trị đó. Sao lưu `db-auth` cùng `pgdata` khi di chuyển bản cài dùng mật khẩu tự sinh.

Lệnh `docker compose -f product/compose.yaml down` dừng ứng dụng và giữ các volume. Khi khởi động lại, API dùng snapshot đang hoạt động. [Cách đóng gói lại bộ tri thức](product/knowledge/README.md) · [Tài liệu API](http://localhost:8000/docs)

## Điều tra thử với dữ liệu có sẵn

1. Vào **Nhập log**, chọn hai tệp `synthetic-sysmon.jsonl` và `synthetic-zeek_conn.jsonl` trong [thư mục mẫu](verification/logs/samples/). Giữ chế độ nhận diện nguồn tự động, kiểm tra số bản ghi rồi bấm **Lưu 2 tệp**.
2. Chọn **Phân tích các tệp đã lưu** và chế độ **Offline**. Trong **Phạm vi và tùy chọn**, nhập host `WIN-LAB-01`, IP `192.0.2.10` và xác nhận ánh xạ. Hai giá trị này thuộc cùng thiết bị trong bộ mẫu. Giữ khoảng thời gian của các tệp rồi bấm **Phân tích log**.
3. Đọc dấu vết ở **Nhận định**. Mở **Bằng chứng**, chọn một dòng để so bản ghi chuẩn hóa với log gốc. Xem các bước xử lý trong **Biện pháp** và tải Markdown hoặc JSON ở **Báo cáo**.
4. Vào **Phân tích**, tìm theo tên hoặc mã (ví dụ `DT-000123`), rồi bấm **Mở**. Trong **Quản lý cuộc điều tra**, bạn có thể đổi tên hoặc phân tích lại với phạm vi cũ. Nếu kết quả đạt ngưỡng tạo cảnh báo, vào **Cảnh báo** để tiếp nhận, ghi chú và cập nhật trạng thái.

**Tổng quan** mở **Bàn giám sát**. Bộ lọc 24 giờ mặc định tính từ sự kiện mới nhất của nguồn đã chọn, nên vẫn dùng được với log lịch sử. **Kho log** cho chọn lại tệp đã nhập. **MITRE ATT&CK** và **Kho tri thức** dùng để tra cứu tài liệu khi cần đối chiếu nhận định.

## Dữ liệu và cấu trúc dự án

| Đường dẫn | Nội dung |
|---|---|
| [product/app](product/app/) | API, bộ đọc log, các agent điều tra, truy xuất tri thức và lưu kết quả |
| [product/frontend](product/frontend/) | Giao diện Streamlit và cấu hình hiển thị |
| [product/knowledge](product/knowledge/) | Danh mục nguồn tri thức, phiên bản và thông tin xuất xứ |
| [verification/logs/cases](verification/logs/cases/README.md) | Các ca mô phỏng có log và kết quả kỳ vọng để tự đối chiếu |
| [verification](verification/README.md) | Bộ test, script đánh giá và môi trường demo riêng |
| [docs](docs/) | Kiến trúc, hướng dẫn vận hành và báo cáo thực nghiệm |

Các log mô phỏng đi kèm đủ để chạy ví dụ trên. Với các thí nghiệm mở rộng, đặt bộ EVTX tải riêng trong `testcase/`, hoặc chuẩn bị dữ liệu OTRF trong `testcase/apt29/`. Kết quả thử nghiệm và các phần Sysmon được tạo trên máy trong `verification/artifacts/`. Xem [hướng dẫn EVTX](docs/TESTCASE_WINDOWS.md) và [cách chuẩn bị APT29 theo ngày](docs/APT29_COMPOUND.md).

## Kiểm thử offline

Từ thư mục gốc, dùng Python 3.12 để tạo môi trường thử nghiệm:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r verification/requirements.txt
.\.venv\Scripts\python.exe -m pytest -c verification/pytest.ini -q verification/tests
```

Các bài test mặc định dùng SQLite tạm. Bài đọc EVTX tải ngoài và bài tích hợp mô hình embedding thật sẽ được bỏ qua khi thiếu dữ liệu hoặc cấu hình tương ứng. Để chạy demo qua HTTP, dùng stack kiểm thử riêng ở cổng **18000** (API) và **18501** (giao diện). [Hướng dẫn kiểm thử, seed demo và đánh giá](verification/README.md)

<details>
<summary>Chạy ứng dụng bằng Python và SQLite</summary>

Sau khi cài môi trường Python như trên, mở hai cửa sổ PowerShell từ thư mục gốc. Chạy API trong cửa sổ thứ nhất:

```powershell
Set-Location product
$env:DATABASE_URL = 'sqlite:///./local-dev.db'
$env:AGENT_MODE = 'offline'
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Chạy giao diện trong cửa sổ thứ hai:

```powershell
Set-Location product/frontend
$env:API_BASE_URL = 'http://127.0.0.1:8000'
..\..\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

</details>

## Tài liệu kỹ thuật

- [Kiến trúc hệ thống](docs/ARCHITECTURE.md) và [sổ tay kỹ thuật đồ án](docs/SO_TAY_KY_THUAT_TOAN_BO_DO_AN.md)
- [Cách đối chiếu log Sysmon và Zeek](docs/DOI_CHIEU_LOG.md)
- [Phương pháp và giới hạn đánh giá](docs/EVALUATION.md)
- [Vận hành kho RAG](docs/RAG_RUNBOOK.md) và [kết quả đánh giá truy xuất](docs/RAG_EVALUATION.md)
