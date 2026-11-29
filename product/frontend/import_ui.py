"""Preview a batch with the API parser before explicitly storing the selected files."""
import hashlib
from html import escape

import streamlit as st

from overview_ui import SOURCE_NAMES


def render(api, analyze, stamp):
    st.title("Nhập log")
    main, side = st.columns([2.2, 1], gap="medium")
    with main, st.container(border=True, key="intake_panel"):
        st.subheader("Tệp tải lên")
        revision = st.session_state.get("import_revision", 0)
        files = st.file_uploader("Chọn log từ máy", accept_multiple_files=True,
                                 type=["evtx", "xml", "jsonl", "ndjson", "json", "log", "tsv", "txt"], key=f"files_{revision}",
                                 help="Windows EVTX, JSON OTRF, Sysmon XML/JSONL, Zeek hoặc web access IIS/Apache.")
        st.caption("EVTX · XML · JSON · JSONL · NDJSON · LOG · TSV · TXT　 |　 Tối đa 50 tệp mỗi lượt")
        if len(files) > 50:
            st.warning("Chọn tối đa 50 tệp cho một lượt nhập.")
        elif files:
            preview_batch(files, api, stamp)
    receipt = st.session_state.get("import_receipt")
    with side, st.container(border=True, key="recent_panel"):
        st.subheader("Mới nhập")
        recent = api("GET", "/api/v1/datasets", params={"limit": 5})
        if recent == []:
            st.caption("Kho log đang trống.")
        for row in recent or []:
            filename = escape(row["filename"])
            source = escape(SOURCE_NAMES.get(row["source"], row["source"]))
            st.markdown(f'<div class="intake-file"><strong>{filename}</strong><span>{source} · {row["total_records"]:,} bản ghi</span><small>{escape(stamp(row["created_at"], True))} UTC</small></div>', unsafe_allow_html=True)
    if receipt:
        with main, st.container(border=True):
            st.subheader("Lượt nhập vừa lưu")
            st.dataframe([{"Tệp": r["filename"], "Nguồn": SOURCE_NAMES[r["source"]],
                           "Trạng thái": "Dùng lại bản đã lưu" if r["status"] == "reused" else "Đã lưu",
                           "Bản ghi thêm": r["imported_records"]} for r in receipt], hide_index=True, width="stretch")
            ids = list(dict.fromkeys(r["dataset_id"] for r in receipt))
            if len(ids) > 20:
                labels = {r["dataset_id"]: r["filename"] for r in receipt}
                ids = st.multiselect("Chọn tối đa 20 tệp cho một lần phân tích", ids,
                                     format_func=labels.get, max_selections=20)
            st.button("Phân tích các tệp đã lưu", on_click=analyze, args=(ids,), disabled=not ids, type="primary")


def preview_batch(files, api, stamp):
    digests = [hashlib.sha256(f.getbuffer()).hexdigest() for f in files]
    sources = []
    with st.expander("Cấu hình nguồn log"):
        for idx, (file, digest) in enumerate(zip(files, digests)):
            source = st.selectbox(file.name, ["auto", *SOURCE_NAMES],
                                  format_func=lambda s: SOURCE_NAMES.get(s, "Tự nhận diện"),
                                  key=f"file_source_{idx}_{digest}")
            mapping = st.text_input(f"Ánh xạ trường · {file.name}", key=f"map_{idx}_{digest}",
                                    placeholder='{"Computer":"host.name","UtcTime":"time_utc","EventID":"event.code"}',
                                    help="Tùy chọn cho JSON. Bên trái là tên trường chuẩn, bên phải là đường dẫn trong tệp. Với Sysmon hãy chọn nguồn Sysmon và dùng giờ UTC cho UtcTime.")
            sources.append((source, mapping.strip()))
    old_cache = st.session_state.get("import_previews", {})
    cache, valid, seen, rows = {}, [], set(), []
    for file, digest, (source, mapping) in zip(files, digests, sources):
        key = (digest, file.name, source, mapping)
        preview = old_cache.get(key)
        if not preview:
            preview = api("POST", "/api/v1/logs/preview", data={"source_type": source, "field_map": mapping},
                          files={"file": (file.name, file.getvalue())}, timeout=120)
        if not preview:
            st.caption(f"Tệp cần kiểm tra: {file.name}")
            continue
        cache[key] = preview
        identity = (digest, preview["source"], mapping)
        reuse = bool(preview["duplicate_of"]) or identity in seen
        seen.add(identity)
        valid.append((file, source, mapping))
        if preview.get("untimed_zeek"):
            st.caption(f"{file.name} · {preview['untimed_zeek']:,} dòng loaded_scripts thiếu thời điểm, được bỏ qua.")
        if preview.get("missing_timezone"):
            st.warning(f"{file.name} · {preview['missing_timezone']} dòng chỉ có giờ địa phương thiếu múi giờ. Các dòng này được bỏ qua.")
        counts = preview.get("source_counts", {})
        display_source = " + ".join(f"{SOURCE_NAMES[k]} ({n:,})" for k, n in counts.items()) if len(counts) > 1 else SOURCE_NAMES[preview["source"]]
        rows.append({"Tệp": file.name, "Nguồn": display_source, "Bản ghi": preview["records"],
                     "Khi lưu": "Dùng lại" if reuse else "Thêm mới", "Bắt đầu UTC": preview["start_time"],
                     "Kết thúc UTC": preview["end_time"], "SHA-256": digest})
    st.session_state.import_previews = cache
    if not rows:
        return
    st.subheader(f"Xem trước · {sum(r['Bản ghi'] for r in rows):,} bản ghi")
    st.dataframe(rows, column_order=["Tệp", "Nguồn", "Bản ghi", "Khi lưu"], width="stretch", hide_index=True)
    with st.expander("Thời gian và mã băm"):
        st.dataframe(rows, column_order=["Tệp", "Bắt đầu UTC", "Kết thúc UTC", "SHA-256"], width="stretch", hide_index=True)
    if len(valid) != len(files):
        st.warning(f"{len(files) - len(valid)} tệp cần kiểm tra. Chỉ các tệp trong bảng xem trước sẽ được lưu.")
    if st.button(f"Lưu {len(valid)} tệp", type="primary", icon=":material/save_alt:"):
        saved = []
        for file, source, mapping in valid:
            row = api("POST", "/api/v1/logs/upload", data={"source_type": source, "field_map": mapping, "reuse_existing": "true"},
                      files={"file": (file.name, file.getvalue())}, timeout=240)
            if row:
                saved.append(row)
            else:
                st.warning(f"Chưa xác nhận lưu {file.name}. Có thể bấm lưu lại, tệp đã có sẽ được dùng lại.")
        if saved:
            st.session_state.import_receipt = saved
        st.session_state.import_previews = {}
        if len(saved) == len(files):
            st.session_state.import_revision = st.session_state.get("import_revision", 0) + 1
            st.rerun()
