import streamlit as st
import pandas as pd
import sqlite3
import json
from collections import Counter
import os
import email
from email.header import decode_header, make_header
from email.utils import parseaddr
import plotly.express as px
from datetime import datetime
import time
from pathlib import Path

# --- Configuration ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "email_analysis.db")
POST_DROPZONE_DIR = os.path.join(BASE_DIR, "post_dropzone")

# --- Database Connections ---
@st.cache_resource
def get_db_connection():
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

 # Single database only (email_analysis.db)

# --- Helper for Domain Extraction ---
def extract_domain_from_email(email_address):
    try:
        name, addr = parseaddr(email_address)
        if '@' in addr:
            return addr.split('@')[-1].lower()
        return None
    except Exception:
        return None

# --- Data Loading ---
def load_data():
    try:
        conn = get_db_connection()
        df = pd.read_sql_query("SELECT * FROM analysis_results ORDER BY timestamp DESC", conn)
        if not df.empty:
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df['date'] = df['timestamp'].dt.date
        return df
    except Exception as e:
        st.error(f"Error loading legacy data: {e}")
        return pd.DataFrame()

 # Telemetry is derived from analysis_results.domain_analysis JSON; no second DB

# --- UI Setup ---
st.set_page_config(page_title="Email Analysis Dashboard", layout="wide")
st.header("📧 Email Analysis Dashboard")

st.sidebar.header("Filters")
initial_data = load_data()
verdict_options = initial_data["verdict"].unique() if not initial_data.empty else []

verdict_filter = st.sidebar.multiselect(
    "Filter by Verdict:",
    options=verdict_options,
    default=verdict_options,
    key="verdict_multiselect",
)

# View options
show_investigation = st.sidebar.checkbox("Show Investigation Tools", value=True)
show_extra_stats = st.sidebar.checkbox("Show Additional Stats", value=True)
top_days_n = st.sidebar.number_input("Top days (by volume)", min_value=3, max_value=30, value=7, step=1, key="top_days_n")

# Reset filters button
if st.sidebar.button("Reset filters"):
    for k in ["verdict_multiselect", "sender_domain_filter", "recent_only_filter"]:
        if k in st.session_state:
            del st.session_state[k]
    st.experimental_rerun()

data = load_data()

if data.empty:
        st.warning("No analysis data found. Add some .eml files to the 'dropzone' directory.")
else:
    filtered_data = data[data["verdict"].isin(verdict_filter)] if verdict_filter else data
    if filtered_data.empty:
        st.warning("No data matches the current filters.")
    else:
        # Parse domain_analysis JSON to expose telemetry columns
        def parse_da(s):
            try:
                v = json.loads(s) if isinstance(s, str) else (s or {})
                return {
                    "sender_domain": v.get("sender_domain"),
                    "whois_source": v.get("whois_source"),
                    "is_recently_created": v.get("is_recently_created"),
                    "whois_registration_date": v.get("whois_registration_date"),
                    "whois_updated_date": v.get("whois_updated_date"),
                }
            except Exception:
                return {"sender_domain": None, "whois_source": None, "is_recently_created": None, "whois_registration_date": None, "whois_updated_date": None}

        da_cols = filtered_data.get("domain_analysis")
        if da_cols is not None:
            extra = filtered_data["domain_analysis"].apply(parse_da).apply(pd.Series)
            view = pd.concat([filtered_data.drop(columns=["domain_analysis"]), extra], axis=1)
        else:
            view = filtered_data

        # Sidebar filters for sender domain and recent-only
        uniq_domains = sorted([d for d in view.get("sender_domain", pd.Series([])).dropna().unique().tolist()])
        sender_filter = st.sidebar.multiselect(
            "Filter by Sender Domain:", options=uniq_domains, default=uniq_domains, key="sender_domain_filter"
        ) if uniq_domains else []
        recent_only = st.sidebar.checkbox("Recent domains only (<=30 days)", value=False, key="recent_only_filter")

        if sender_filter:
            view = view[view["sender_domain"].isin(sender_filter)]
        # Ensure is_recently_created exists and is boolean; derive from registration date if needed
        if "is_recently_created" in view.columns:
            try:
                view["is_recently_created"] = view["is_recently_created"].fillna(False).astype(bool)
            except Exception:
                pass
        elif "whois_registration_date" in view.columns:
            try:
                reg = pd.to_datetime(view["whois_registration_date"], errors="coerce")
                cutoff = pd.Timestamp.now(tz=None) - pd.Timedelta(days=30)
                view["is_recently_created"] = reg >= cutoff
            except Exception:
                view["is_recently_created"] = False
        if recent_only and "is_recently_created" in view.columns:
            view = view[view["is_recently_created"].astype(bool)]

        # We keep full_response only for Telemetry tab; do not derive screenshot column for the table view

        # Compact WHOIS dates to YYYY-MM-DD for table display
        for c in ("whois_registration_date", "whois_updated_date"):
            if c in view.columns:
                try:
                    view[c] = pd.to_datetime(view[c], errors="coerce").dt.date.astype(str)
                except Exception:
                    pass

        st.markdown("#### Overall Summary")
        total_analyzed = len(view)
        malicious_count = len(view[view["verdict"] == "Malicious"])
        suspicious_count = len(view[view["verdict"] == "Suspicious"])
        malicious_rate = (malicious_count / total_analyzed * 100) if total_analyzed > 0 else 0

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Total Emails Analyzed", total_analyzed)
        col2.metric("Malicious Emails", malicious_count)
        col3.metric("Malicious Rate", f"{malicious_rate:.2f}%")
        col4.metric("Last Updated", datetime.now().strftime("%Y-%b-%d %H:%M"))

        st.divider()

        chart_col1, chart_col2 = st.columns(2)
        with chart_col1:
            st.markdown("#### Analysis Verdicts")
            verdict_counts = view["verdict"].value_counts()
            fig = px.pie(verdict_counts, values=verdict_counts.values, names=verdict_counts.index, hole=.3)
            fig.update_traces(textinfo='percent+label')
            st.plotly_chart(fig, use_container_width=True)

        with chart_col2:
            st.markdown("#### Recent Domain Signals")
            if "is_recently_created" in view.columns:
                recent_series = view["is_recently_created"].fillna(False).astype(bool)
                rc = recent_series.value_counts()
                if not rc.empty:
                    names = ["recent" if bool(k) else "not recent" for k in rc.index]
                    fig = px.pie(rc, values=rc.values, names=names, hole=.3)
                    fig.update_traces(textinfo='percent+label')
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No recent domain data available.")
            else:
                st.info("No recent domain data available.")

        if show_extra_stats:
            st.divider()
            st.markdown("#### Additional Stats")
            ca1, ca2, ca3 = st.columns(3)
            unique_domains = view.get("sender_domain", pd.Series([])).dropna().nunique()
            recent_count = int(view.get("is_recently_created", pd.Series([])).fillna(False).astype(bool).sum())
            ca1.metric("Unique Sender Domains", unique_domains)
            ca2.metric("Recent Domains", f"{recent_count} ({(recent_count/total_analyzed*100 if total_analyzed else 0):.1f}%)")
            try:
                tmin = pd.to_datetime(view['timestamp']).min().strftime('%Y-%m-%d')
                tmax = pd.to_datetime(view['timestamp']).max().strftime('%Y-%m-%d')
                ca3.metric("Time Range", f"{tmin} → {tmax}")
            except Exception:
                pass

            stat_col1, stat_col2 = st.columns(2)
            with stat_col1:
                st.markdown("Top Sender Domains")
                sdc = view.get('sender_domain')
                if sdc is not None:
                    top_domains = sdc.value_counts().head(10)
                    if not top_domains.empty:
                        st.dataframe(top_domains.reset_index().rename(columns={'index': 'Domain', 'sender_domain': 'Count'}), use_container_width=True)
                    else:
                        st.info("No sender domain data available.")
            with stat_col2:
                st.markdown("WHOIS Source Distribution")
                wsrc = view.get('whois_source')
                if wsrc is not None and not wsrc.dropna().empty:
                    wcounts = wsrc.value_counts()
                    fig = px.pie(wcounts, values=wcounts.values, names=wcounts.index, hole=.3)
                    fig.update_traces(textinfo='percent+label')
                    st.plotly_chart(fig, use_container_width=True)

            # Top TLDs (rough extraction from sender_domain)
            try:
                sdc = view.get('sender_domain')
                if sdc is not None and not sdc.dropna().empty:
                    tlds = sdc.astype(str).str.lower().str.split('.')
                    # naive: last label as TLD (may not handle multi-part ccTLDs)
                    tld_series = tlds.apply(lambda parts: parts[-1] if parts else None)
                    tld_counts = tld_series.value_counts().head(10)
                    if not tld_counts.empty:
                        st.markdown("#### Top TLDs")
                        col_t1, col_t2 = st.columns([1, 2])
                        with col_t1:
                            st.dataframe(tld_counts.reset_index().rename(columns={'index': 'TLD', 0: 'Count'}), use_container_width=True)
                        with col_t2:
                            fig = px.bar(tld_counts.sort_values(ascending=False), title='Top TLDs')
                            st.plotly_chart(fig, use_container_width=True)
            except Exception:
                pass

            # Top N days with most emails (volume spikes)
            try:
                dates = pd.to_datetime(view['timestamp'], errors='coerce').dt.date
                day_counts = dates.value_counts().sort_values(ascending=False).head(int(top_days_n))
                if not day_counts.empty:
                    st.markdown("#### Top Days by Volume")
                    col_a, col_b = st.columns([1, 2])
                    with col_a:
                        st.dataframe(day_counts.reset_index().rename(columns={'index': 'Date', 'timestamp': 'Count'}), use_container_width=True)
                    with col_b:
                        fig = px.bar(day_counts.sort_index(), title='Volume by Day')
                        st.plotly_chart(fig, use_container_width=True)
            except Exception:
                pass

        st.divider()

        st.markdown("#### Detailed Analysis Results")
        cols_to_drop = [c for c in ['date'] if c in view.columns]
        table_df = view.drop(columns=cols_to_drop)

        # Reorder columns: place WHOIS registration/updated dates next to verdict
        whois_cols = [c for c in ["whois_registration_date", "whois_updated_date"] if c in table_df.columns]
        if "verdict" in table_df.columns and whois_cols:
            cols = [c for c in table_df.columns if c not in whois_cols]
            try:
                vidx = cols.index("verdict")
                for offset, wcol in enumerate(whois_cols, start=1):
                    cols.insert(vidx + offset, wcol)
                table_df = table_df[cols]
            except ValueError:
                pass

        # Remove screenshot_path/screenshot/full_response from table and label WHOIS columns
        column_config = {}
        drops = []
        for c in ("screenshot_path", "screenshot", "full_response"):
            if c in table_df.columns:
                drops.append(c)
        if drops:
            table_df = table_df.drop(columns=drops)
        for col, label in (("whois_registration_date", "WHOIS Registered"), ("whois_updated_date", "WHOIS Updated")):
            if col in table_df.columns:
                try:
                    column_config[col] = st.column_config.TextColumn(label)
                except Exception:
                    pass

        st.dataframe(table_df, use_container_width=True, column_config=column_config)

        if show_investigation:
            st.markdown("#### Investigation Tools")
            selected = st.selectbox(
                "Select an analysis:",
                view.index,
                format_func=lambda x: f"{view.loc[x, 'filename']} ({view.loc[x, 'timestamp']})",
                key="legacy_select",
            )
            if selected is not None:
                filename = view.loc[selected, "filename"]
                eml_path = os.path.join(POST_DROPZONE_DIR, filename)
                tabs = st.tabs(["Raw EML", "Raw Headers", "Telemetry"]) 
                with tabs[0]:
                    if os.path.exists(eml_path):
                        with open(eml_path, 'r', encoding='utf-8', errors='ignore') as f:
                            st.code(f.read(), language="eml")
                    else:
                        st.warning(f"Could not find original EML file at: {eml_path}")

                with tabs[1]:
                    if os.path.exists(eml_path):
                        with open(eml_path, 'r', encoding='utf-8', errors='ignore') as f:
                            msg = email.message_from_string(f.read())
                        headers_text = "\n".join([f"{k}: {v}" for k, v in msg.items()])
                        st.code(headers_text, language="eml")
                    else:
                        st.warning(f"Could not find original EML file at: {eml_path}")

                with tabs[2]:
                    # Telemetry: only show sender domain and full OCR text
                    row = view.loc[selected]
                    # Prefer expanded column, fallback to JSON
                    sender_dom = row.get("sender_domain")
                    if pd.isna(sender_dom) or not sender_dom:
                        try:
                            da_fallback = json.loads(row.get("domain_analysis") or "{}")
                            sender_dom = da_fallback.get("sender_domain")
                        except Exception:
                            sender_dom = None
                    st.subheader("Sender Domain")
                    st.write(sender_dom or "(not available)")

                    try:
                        fr = json.loads(row.get("full_response") or "{}")
                    except Exception:
                        fr = {}
                    ocr_text = fr.get("ocr_text") if isinstance(fr, dict) else None
                    st.subheader("Full OCR")
                    if ocr_text:
                        st.code(ocr_text)
                    else:
                        st.info("No OCR text captured for this item.")

# --- Auto-refresh ---
time.sleep(10)
st.rerun()
