"""UTC filters for event time and operational timestamps."""
from datetime import date, datetime, time, timedelta, timezone

import streamlit as st


def bounds_inputs(key, start, end):
    values = []
    for side, label, default in (("from", "Từ", start), ("to", "Đến", end)):
        day, clock = st.columns([1.2, 1])
        day_key, time_key = f"{key}_{side}_day", f"{key}_{side}_time"
        st.session_state.setdefault(day_key, default.date())
        st.session_state.setdefault(time_key, default.time().isoformat())
        chosen = day.date_input(f"{label} ngày (UTC)", min_value=date(1900, 1, 1),
                                max_value=date(2200, 12, 31), key=day_key, format="DD/MM/YYYY")
        value = clock.text_input(f"{label} giờ (UTC)", key=time_key,
                                 help="Giờ:phút:giây, có thể thêm phần thập phân của giây.")
        try:
            parsed = time.fromisoformat(value.strip())
            if parsed.tzinfo or chosen is None:
                raise ValueError
            values.append(datetime.combine(chosen, parsed, tzinfo=timezone.utc))
        except ValueError:
            values.append(None)
    if None in values:
        st.error("Nhập đủ ngày và giờ UTC, ví dụ 08:30:15 hoặc 08:30:15.123456.")
    elif values[0] > values[1]:
        st.error("Thời điểm bắt đầu phải trước hoặc bằng thời điểm kết thúc.")
    else:
        return tuple(values)
    return None


def range_filter(key, label, *, event_time=False, control=st):
    periods = ["1 giờ", "24 giờ", "7 ngày", "30 ngày", "Toàn bộ", "Tùy chọn"]
    st.session_state.setdefault(f"{key}_period", "24 giờ" if event_time else "Toàn bộ")
    selected = control.selectbox(label, periods, key=f"{key}_period",
                                 help="Tính từ sự kiện cuối của nguồn đã chọn." if event_time else "Tính theo giờ UTC.")
    if selected == "Toàn bộ":
        return {}
    hours = {"1 giờ": 1, "24 giờ": 24, "7 ngày": 168, "30 ngày": 720}.get(selected)
    if hours and event_time:
        return {"hours": hours}
    now = datetime.now(timezone.utc)
    if hours:
        start, end = now - timedelta(hours=hours), now
    else:
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        window = bounds_inputs(key, start, start.replace(hour=23, minute=59, second=59, microsecond=999999))
        if window is None:
            return None
        start, end = window
    return {"start_time": start.isoformat(), "end_time": end.isoformat()}
