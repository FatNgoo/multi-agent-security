# Kiểm thử OTRF APT29 với Sysmon và Zeek

## Dữ liệu cần chuẩn bị

Bộ log APT29 được tải riêng. Từ [bộ dữ liệu OTRF APT29](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29), sao chép các tệp dưới đây vào thư mục `testcase/apt29/` ở gốc dự án, giữ nguyên cấu trúc:

```text
day1/apt29_evals_day1_manual.zip
day1/zeek/combined_zeek.log
day2/apt29_evals_day2_manual.zip
day2/zeek/combined_zeek.log
```

Chạy các lệnh ở mục **Chuẩn bị lại Sysmon từ tệp gốc** trước khi nhập ngày tương ứng vào giao diện. Nếu chỉ muốn thử ứng dụng ngay sau khi clone, dùng [log mô phỏng đi kèm](../verification/logs/samples/).

## Nhập một ngày trên giao diện

1. Mở [giao diện sản phẩm](http://localhost:8501) và chọn **Nhập log**. Để dùng kho kiểm thử riêng, mở [giao diện kiểm thử](http://localhost:18501).
2. Chọn `testcase/apt29/day1/zeek/combined_zeek.log`, sau đó thêm cả 5 tệp `.jsonl` trong `verification/artifacts/apt29/day1/sysmon/`. Với Day 2, đổi cả hai đường dẫn sang `day2` và chọn 13 tệp Sysmon. Tệp `manifest.json` là bảng kê. Các tệp Zeek riêng chứa lại dữ liệu đã có trong `combined_zeek.log`. Mỗi lần thử chỉ cần một bản của mỗi nguồn.
3. Giữ **Tự nhận diện**. Trong bảng **Xem trước**, kiểm số bản ghi và thời gian UTC theo bảng bên dưới. Bấm **Lưu 6 tệp** hoặc **Lưu 14 tệp**, sau đó chọn **Phân tích các tệp đã lưu → Phân tích log**. Giữ khoảng thời gian mặc định của toàn bộ các tệp vừa chọn. Nếu nhập thành nhiều lượt, chọn lại đủ các tệp của cùng ngày ở màn hình phân tích.
4. Mở **Bằng chứng → Khoảng thu kết nối theo nguồn (UTC)**. Để đối chứng trên bản ghi gốc, xem `UtcTime`, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort` và `Protocol` của Sysmon Event ID 3. Bên Zeek `conn`, đối chiếu với `ts` (Unix UTC), `id_orig_h`, `id_orig_p`, `id_resp_h`, `id_resp_p` và `proto`. Trường `uid` cho phép tra tiếp các bản ghi Zeek của cùng kết nối.

## Kết quả trên các tệp trong testcase

| Thư mục | Sysmon | Sysmon Event ID 3 | Zeek có thời gian | Zeek conn | Tổng sự kiện nhập |
|---|---:|---:|---:|---:|---:|
| Day 1 | 143.884 | 1.229 | 2.140 | 613 | 146.024 |
| Day 2 | 407.265 | 2.186 | 2.784 | 1.172 | 410.049 |

Tệp Zeek Day 2 còn có 2.880 dòng `loaded_scripts` chỉ liệt kê script trên cảm biến và thiếu `ts`. Màn hình xem trước báo số dòng này. Các luồng bổ sung có thời gian như `ssl` vẫn tra được trong bằng chứng.

| Thư mục | Sysmon Event ID 3 (UTC) | Zeek conn (UTC) | Bản ghi Sysmon trùng hai đầu IP/cổng và giao thức | Khớp thêm thời gian ±2 giây |
|---|---|---|---:|---:|
| Day 1 | 02/05/2020 02:55:25–03:27:55 | 30/04/2020 00:06:38–00:45:00 | 10 | 0 |
| Day 2 | 02/05/2020 07:51:06–08:29:22 | 01/05/2020 07:02:02–07:34:21 | 407 | 0 |

Mỗi hàng đối chiếu các tệp trong **cùng thư mục ngày**. Cả hai khoảng thu đều rời nhau. Do đó các tệp này kiểm thử được việc nhập, phân tích chung và cảnh báo lệch thời gian. Chỉ từ các trường trên chưa thể xác nhận một tiến trình Sysmon và một luồng Zeek đã ghi cùng kết nối. Nguyên nhân chênh ngày chưa được xác định.

## Chuẩn bị lại Sysmon từ tệp gốc

Hai ZIP Windows chứa JSON Lines của nhiều provider. Từ thư mục gốc dự án, chạy các lệnh sau để tạo các phần Sysmon tối đa 64 MiB. Nếu thư mục đích đã có bảng kê và các phần, dùng trực tiếp hoặc chọn một thư mục đích mới.

```powershell
.\.venv\Scripts\python.exe verification/scripts/prepare_compound_sysmon.py testcase/apt29/day1/apt29_evals_day1_manual.zip verification/artifacts/apt29/day1/sysmon
.\.venv\Scripts\python.exe verification/scripts/prepare_compound_sysmon.py testcase/apt29/day2/apt29_evals_day2_manual.zip verification/artifacts/apt29/day2/sysmon
```

Script lọc theo `SourceName=Microsoft-Windows-Sysmon`, sao chép nguyên dòng JSON gốc và ghi SHA-256 của ZIP, số dòng và phạm vi dòng gốc của từng phần vào bảng kê. Các phần chỉ gồm Sysmon. ZIP gốc vẫn chứa những kênh Windows khác.

## Chạy lại phép đối chiếu toàn bộ

```powershell
Push-Location verification
docker compose --env-file ../product/.env up -d --build
..\.venv\Scripts\python.exe -m scripts.check_apt29
Pop-Location
```

Script kiểm tra API thuộc môi trường verification, nhập hoặc dùng lại các tệp, quét tất cả Sysmon Event ID 3 và Zeek conn, rồi chạy một điều tra offline cho mỗi ngày. Màn hình điều tra giới hạn số bằng chứng trả về. Báo cáo results.json (`verification/artifacts/apt29/results.json`) ghi riêng số sự kiện thuộc phạm vi, số được trả về, khoảng UTC đến microsecond, số kết nối đối chiếu và ID điều tra để mở lại.
