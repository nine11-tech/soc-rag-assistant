"""Render conversation notices with their existing localized messages."""

from typing import Any

import streamlit as st


def render_notice(index: int | str, message: dict[str, Any], labels: dict[str, str]) -> None:
    error = message.get("error")
    kind = "blocking-notice" if error else "notice"
    with st.container(key=f"{kind}-{index}"):
        if error:
            st.error(labels[message["label"]], icon=None)
        else:
            st.text(labels[message["label"]])
        if validation := message.get("validation"):
            st.text(labels[f"input_{validation['code']}"].format(**validation["params"]))
        elif message.get("details"):
            st.code(message["details"], language=None)
