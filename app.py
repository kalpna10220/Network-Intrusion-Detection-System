"""
Streamlit interface for the Intrusion Detection System.
"""

import threading
import time
from datetime import datetime, timedelta

import altair as alt
import pandas as pd
import streamlit as st

from config import LOG_FILE
from detection import DetectionEngine
from main import start_sniffer
from utils import get_log_entries, send_alert

# Set page title and favicon
st.set_page_config(
    page_title="Network Intrusion Detection System",
    page_icon="🛡️",
    layout="wide",
)

# Initialize session state
if "sniffer_running" not in st.session_state:
    st.session_state.sniffer_running = False
    st.session_state.sniff_thread = None
    st.session_state.alerts_count = 0
    st.session_state.websites_count = 0
    st.session_state.last_refresh = datetime.now()

# Header with logo
st.title("🛡️ Network Intrusion Detection System")

# Dashboard layout
col1, col2 = st.columns([1, 2])

with col1:
    # Status and controls
    st.subheader("System Status")

    # Start/Stop button
    if not st.session_state.sniffer_running:
        if st.button("▶️ Start Monitoring"):
            st.session_state.sniff_thread = start_sniffer()
            st.session_state.sniffer_running = True
            st.success("IDS started successfully!")
            st.rerun()
    else:
        if st.button("⏹️ Stop Monitoring"):
            st.session_state.sniffer_running = False
            st.warning("IDS stopping... (may take a moment)")
            st.rerun()

    # Status indicators
    status_col1, status_col2 = st.columns(2)
    with status_col1:
        st.metric(
            "Status", "Active ✅" if st.session_state.sniffer_running else "Inactive ❌"
        )
    with status_col2:
        st.metric(
            "Uptime",
            (
                f"{(datetime.now() - st.session_state.last_refresh).seconds} sec"
                if st.session_state.sniffer_running
                else "0 sec"
            ),
        )

    # Test alert
    st.subheader("Test Functionality")
    test_col1, test_col2 = st.columns(2)
    with test_col1:
        if st.button("Test Email Alert"):
            if send_alert("Test Alert", "This is a test alert from your IDS system."):
                st.success("Test alert sent!")

    # System information
    st.subheader("System Information")
    st.info(f"Monitoring Interface: {st.session_state.get('interface', 'WiFi')}")
    st.info(f"Log File: {LOG_FILE}")

with col2:
    # Tabbed interface for different views
    tab1, tab2 = st.tabs(["Security Logs", "Alerts"])

    # with tab1:
    #     st.subheader("Recently Visited Websites")

    #     # Get visited websites data
    #     websites = DetectionEngine.get_visited_websites()
    #     if websites:
    #         df = pd.DataFrame(websites)
    #         st.dataframe(df, use_container_width=True)

    #         # Visualization of website visits over time
    #         if len(df) > 5:
    #             st.subheader("Website Visit Timeline")
    #             df["time"] = pd.to_datetime(df["time"])
    #             chart = (
    #                 alt.Chart(df)
    #                 .mark_circle()
    #                 .encode(x="time:T", y="url:N", tooltip=["url", "time"])
    #                 .interactive()
    #             )
    #             st.altair_chart(chart, use_container_width=True)
    #     else:
    #         st.info("No websites visited yet. Start monitoring to capture data.")

    with tab1:
        st.subheader("System Logs")

        # Display logs with auto-refresh
        if st.button("🔄 Refresh Logs"):
            pass  # The logs will refresh below

        logs = get_log_entries(100)
        log_container = st.container()

        with log_container:
            for log in logs:
                # Color-code log entries
                if "WARNING" in log or "ALERT" in log:
                    st.warning(log)
                elif "ERROR" in log:
                    st.error(log)
                else:
                    st.text(log)

    with tab2:
        st.subheader("Security Alerts")

        # Filter logs for alerts and warnings
        alert_logs = [
            log
            for log in get_log_entries(100)
            if any(x in log for x in ["WARNING", "ALERT", "DETECTED"])
        ]

        if alert_logs:
            for alert in alert_logs:
                st.error(alert)
        else:
            st.success(
                "No security alerts detected. Your network appears to be secure."
            )

# Footer
st.markdown("---")
st.markdown("Network Intrusion Detection System | © 2025")

# Auto-refresh the page every 10 seconds if monitoring is active
if st.session_state.sniffer_running:
    time.sleep(10)
    st.rerun()
