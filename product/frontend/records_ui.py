"""Select a displayed record and keep its details tied to the current result set."""
import streamlit as st


def record_table(records, rows, *, id_field, key, columns=None, max_rows=8, column_config=None):
    identities = tuple(record[id_field] for record in records)
    selected = st.dataframe(
        rows, hide_index=True, width="stretch", row_height=42,
        height=38 + 42 * min(len(rows), max_rows), column_order=columns,
        column_config=column_config, on_select="rerun", selection_mode="single-row",
        key=f"{key}_{hash(identities)}",
    ).selection.rows
    return records[selected[0]] if selected and selected[0] < len(records) else None
