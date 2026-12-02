"""Overview of imported telemetry and independently generated investigation alerts."""
from datetime import datetime, timezone
from html import escape
from math import floor

import altair as alt
import pandas as pd
import streamlit as st

from records_ui import record_table


SOURCE_NAMES = {"sysmon": "Sysmon · Endpoint", "zeek_conn": "Zeek · Kết nối",
                "zeek_dns": "Zeek · DNS", "zeek_http": "Zeek · HTTP", "windows_event": "Windows Event Log", "web_access": "Web access",
                "zeek_other": "Zeek · Bổ trợ", "zeek_combined": "Zeek · Tệp tổng hợp"}
SOURCE_COLORS = {"sysmon": "#207c86", "zeek_conn": "#4165b3", "zeek_dns": "#8055ae", "zeek_http": "#b57516",
                 "windows_event": "#4a708d", "web_access": "#a74876", "zeek_other": "#787338", "zeek_combined": "#505060"}
EVENT_NAMES = {1: "Tạo tiến trình", 3: "Kết nối mạng", 11: "Tạo tệp", 12: "Tạo hoặc xóa khóa",
               13: "Ghi giá trị registry", 14: "Đổi tên registry", 22: "Truy vấn DNS"}
LEVELS = [("critical", "Nghiêm trọng"), ("high", "Cao"), ("medium", "Trung bình"), ("low", "Thấp")]


def kind(source, event_id):
    if source == "sysmon":
        return f'ID {event_id} · {EVENT_NAMES.get(event_id, "Sysmon")}'
    if source == "windows_event":
        return f"Windows · ID {event_id}"
    return SOURCE_NAMES[source]


def source_summary(counts):
    total = sum(counts.values())
    entries = sorted(counts.items(), key=lambda item: item[1], reverse=True)
    segments = []
    legend = []
    for source, count in entries:
        percent = 100 * count / total
        color = SOURCE_COLORS[source]
        segments.append(f'<i style="flex:{count};background:{color}"></i>')
        legend.append(f'<li><i style="background:{color}"></i><span>{SOURCE_NAMES[source]}</span>'
                      f'<b>{count:,}</b><small>{percent:.1f}%</small></li>')
    st.markdown(f'<div class="mix"><div class="mix-bar" aria-hidden="true">{"".join(segments)}</div>'
                f'<ul>{"".join(legend)}</ul></div>', unsafe_allow_html=True)


def timeline(data):
    if not data["bins"]:
        st.markdown('<div class="plot-empty">Nhập log để xem phân bố theo thời gian.</div>', unsafe_allow_html=True)
        return
    step = data["step"]
    counts = {(entry["ts"], entry["source"]): entry["count"] for entry in data["bins"]}
    first = floor(datetime.fromisoformat(data["start"]).timestamp() / step) * step
    last = floor(datetime.fromisoformat(data["end"]).timestamp() / step) * step
    rows = [{"UTC": datetime.fromtimestamp(ts, timezone.utc), "Nguồn": SOURCE_NAMES[src],
             "Bản ghi": counts.get((ts, src), 0)}
            for ts in range(first, last + 1, step) for src in data["sources"]]
    frame = pd.DataFrame(rows)
    frame["Đầu khoảng UTC"] = frame["UTC"].dt.strftime("%d/%m/%Y %H:%M:%S")
    colors = alt.Scale(domain=list(SOURCE_NAMES.values()), range=list(SOURCE_COLORS.values()))
    span = last - first
    ticks = ("%Y" if span >= 3 * 365 * 86400 else "%m/%Y" if span >= 120 * 86400 else
             "%d/%m" if span >= 2 * 86400 else "%H:%M:%S" if step < 60 else "%H:%M")
    chart = alt.Chart(frame).mark_bar(size=12, cornerRadiusTopLeft=2, cornerRadiusTopRight=2).encode(
        x=alt.X("UTC:T", title="Thời gian UTC", scale=alt.Scale(type="utc"),
                axis=alt.Axis(format=ticks, tickCount=6, labelOverlap=True)),
        y=alt.Y("Bản ghi:Q", title="Bản ghi", axis=alt.Axis(tickMinStep=1), stack="zero"),
        color=alt.Color("Nguồn:N", scale=colors, legend=None),
        tooltip=["Đầu khoảng UTC:N", "Nguồn:N", "Bản ghi:Q"]
    ).properties(height=195).configure(background="white").configure_view(stroke=None).configure_axis(
        domain=False, ticks=False, gridColor="#e0e9ec", labelColor="#44586a", titleColor="#44586a",
        labelFontSize=13, titleFontSize=13, labelPadding=6)
    chart = chart.configure_axisX(grid=False)
    st.altair_chart(chart, width="stretch", theme=None)


def ranking(types):
    if not types:
        st.markdown('<div class="plot-empty">Các loại sự kiện sẽ xuất hiện sau khi nhập log.</div>', unsafe_allow_html=True)
        return
    largest = max(row["count"] for row in types)
    bars = []
    for row in types:
        source, count = row["source"], row["count"]
        label = escape(kind(source, row["event_id"]))
        bars.append(f'<div class="rank-label"><span>{label}</span><b>{count:,}</b></div>'
                    f'<div class="rank-track"><i style="width:{100 * count / largest:.2f}%;background:{SOURCE_COLORS[source]}"></i></div>')
    st.markdown('<div class="rank-list">' + "".join(bars) + '</div>', unsafe_allow_html=True)


def recent_events(data, api):
    recent = data["recent"]
    rows = [{"Sự kiện": kind(r["source"], r["event_id"]), "Máy": r["host"] or "—",
             "Thời gian UTC": r["timestamp"].replace("T", " ").removesuffix("+00:00")} for r in recent]
    st.caption("Chọn dòng để đối chiếu bản ghi gốc.")
    row = record_table(recent, rows, key="recent_events", id_field="evidence_id", max_rows=5)
    if row:
        st.caption(f'{row["filename"]} · Dòng {row["record_index"]} · {SOURCE_NAMES[row["source"]]}')
        event = api("GET", f'/api/v1/evidence/{row["evidence_id"]}')
        if event:
            st.json(event.get("raw", {}), expanded=1)


def render(api, navigate, open_alerts, open_job, job_rows):
    with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.title("Bàn giám sát", width="content")
        st.button("Nhập log", icon=":material/upload_file:", on_click=navigate, args=("Nhập log",))
    chart_col, queue_col = st.columns([1.85, 1], gap="medium")
    with chart_col, st.container(border=True, key="telemetry"):
        with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
            st.subheader("Hoạt động sự kiện", width="content")
            with st.popover("Lọc", icon=":material/tune:"):
                source = st.selectbox("Nguồn sự kiện", ["all", *SOURCE_NAMES],
                                      format_func=lambda s: SOURCE_NAMES.get(s, "Tất cả nguồn"))
                periods = {24: "24 giờ cuối", 1: "1 giờ cuối", 168: "7 ngày cuối", 0: "Toàn bộ dữ liệu"}
                hours = st.selectbox("Khoảng thời gian", list(periods), format_func=periods.get,
                                     help="Tính từ sự kiện mới nhất của nguồn đã chọn.")
        data = api("GET", "/api/v1/overview", params={"source": source, "hours": hours})
        if data:
            scope = f'{periods[hours]} · {SOURCE_NAMES.get(source, "Tất cả nguồn")}'
            if data["end"]:
                end = datetime.fromisoformat(data["end"])
                scope += f" · Đến {end:%d/%m/%Y %H:%M} UTC"
            st.markdown(f'<div class="chart-total"><b>{sum(data["sources"].values()):,}</b><span>bản ghi</span></div>'
                        f'<div class="chart-scope">{scope}</div>', unsafe_allow_html=True)
            if data["recent"]:
                view = st.segmented_control("Hiển thị sự kiện", ["Theo nguồn", "Thời gian", "Loại sự kiện", "Gần nhất"],
                                            default="Theo nguồn", required=True, label_visibility="collapsed")
                if view == "Thời gian":
                    timeline(data)
                    start, end = (datetime.fromisoformat(data[k]) for k in ("start", "end"))
                    st.caption(f'{start:%d/%m/%Y %H:%M} – {end:%d/%m/%Y %H:%M} UTC')
                elif view == "Theo nguồn":
                    source_summary(data["sources"])
                elif view == "Loại sự kiện":
                    ranking(data["types"])
                else:
                    recent_events(data, api)
            else:
                st.info("Chưa có bản ghi trong phạm vi này. Hãy đổi bộ lọc hoặc nhập log.")
    with queue_col:
        with st.container(key="alert_queue"):
            st.subheader("Chờ tiếp nhận")
            metrics = api("GET", "/api/v1/metrics")
            if metrics:
                st.markdown(f'<div class="queue-total"><b>{metrics["alerts"].get("new", 0):,}</b> cảnh báo mới</div>',
                            unsafe_allow_html=True)
            st.button("Mở hộp cảnh báo", icon=":material/inbox:", on_click=open_alerts, width="stretch")
        if data:
            with st.expander("Mức độ của toàn bộ cảnh báo"):
                counts = data["alerts"]
                names = dict(LEVELS, informational="Thông tin", unknown="Chưa xác định")
                for key, count in sorted(counts.items(), key=lambda item: item[1], reverse=True):
                    st.markdown(f'<div class="source-row"><span>{escape(names.get(key,key))}</span><b>{count:,}</b></div>',
                                unsafe_allow_html=True)
                if not counts:
                    st.caption("Chưa có cảnh báo.")
    with st.container(border=True, key="recent_cases"):
        with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
            st.subheader("Điều tra gần đây", width="content")
            st.button("Xem lịch sử", on_click=navigate, args=("Lịch sử phân tích",))
        jobs = api("GET", "/api/v1/investigations", params={"limit": 4})
        if jobs:
            for job, row in zip(jobs, job_rows(jobs)):
                severity = job.get("severity")
                tone = severity if severity in dict(LEVELS) else "neutral"
                with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center",
                                  key=f'case_row_{job["investigation_id"]}'):
                    st.markdown(f'<div class="case-entry"><strong>{escape(row["Tệp phân tích"])}</strong>'
                                f'<span>{escape(row["Trạng thái"])} · {escape(row["Tạo lúc (UTC)"])} UTC</span></div>',
                                unsafe_allow_html=True)
                    with st.container(horizontal=True, width="content", vertical_alignment="center"):
                        if severity:
                            st.markdown(f'<span class="badge {tone}">{escape(row["Mức ưu tiên"])}</span>',
                                        unsafe_allow_html=True)
                        st.button("Mở", key=f'open_recent_{job["investigation_id"]}', help=f'Mở điều tra {job["investigation_id"][:8]}',
                                  on_click=open_job, args=(job["investigation_id"], "Phân tích"))
        elif jobs == []:
            st.caption("Chưa có lượt phân tích.")
