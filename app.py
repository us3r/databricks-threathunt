"""
ThreatHunt — Databricks Apps Native
Threat hunting PoC built on Streamlit + Databricks SQL Connector + Databricks SDK

Three pages:
  - Hunt Workspace  : hypothesis → LLM → SQL → results with pivot to Timeline
  - Entity Timeline : full event history for any entity across all sources
  - Hunt Board      : kanban-style tracking of active hunts (persisted in Delta)

Deploy:
  Upload app.py, app.yaml, requirements.txt to Databricks workspace.
  Set WAREHOUSE_ID and HUNTS_TABLE in app.yaml env section.
"""

import os
import json
import streamlit as st
import pandas as pd
from datetime import datetime, timedelta

from databricks import sql
from databricks.sdk.core import Config
from databricks.sdk import WorkspaceClient
from databricks.sdk.service.serving import ChatMessage, ChatMessageRole

# ── Config ────────────────────────────────────────────────────────────────────
cfg          = Config()  # auto-configured in Databricks Apps
WAREHOUSE_ID = os.getenv("WAREHOUSE_ID", "")
HTTP_PATH    = f"/sql/1.0/warehouses/{WAREHOUSE_ID}"
LLM_ENDPOINT = os.getenv("LLM_ENDPOINT", "databricks-meta-llama-3-3-70b-instruct")
EVENTS_TABLE = os.getenv("EVENTS_TABLE", "security.events.network_connections")
HUNTS_TABLE  = os.getenv("HUNTS_TABLE",  "security.hunts.board")

# ── Streamlit page config ─────────────────────────────────────────────────────
st.set_page_config(
    page_title="ThreatHunt",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
  [data-testid="stSidebar"] { background:#ffffff; }
  .stButton>button { border-radius:4px; font-weight:500; }
  div[data-testid="metric-container"] {
    background:white; border:1px solid #e2e0d8;
    border-radius:6px; padding:12px 16px;
  }
  .risk-high  { color:#c4280a; font-weight:600; }
  .risk-med   { color:#9a5700; font-weight:600; }
  .risk-low   { color:#1a6b3c; font-weight:600; }
</style>
""", unsafe_allow_html=True)

# ── SQL connection (cached per session) ───────────────────────────────────────
@st.cache_resource
def get_conn():
    if not WAREHOUSE_ID:
        return None
    return sql.connect(
        server_hostname=cfg.host,
        http_path=HTTP_PATH,
        credentials_provider=lambda: cfg.authenticate,
    )

def run_sql(query: str) -> pd.DataFrame:
    conn = get_conn()
    if conn is None:
        return pd.DataFrame()
    try:
        with conn.cursor() as cur:
            cur.execute(query)
            return cur.fetchall_arrow().to_pandas()
    except Exception as e:
        st.error(f"SQL error: {e}")
        return pd.DataFrame()

# ── LLM: hypothesis → SQL ─────────────────────────────────────────────────────
@st.cache_resource
def get_workspace_client():
    return WorkspaceClient()

def hypothesis_to_sql(hypothesis: str, table: str) -> str:
    try:
        schema_df = run_sql(f"DESCRIBE TABLE {table}")
        schema_str = "\n".join(
            f"  {r['col_name']} {r['data_type']}"
            for _, r in schema_df.iterrows()
            if not str(r.get("col_name","")).startswith("#")
        ) if not schema_df.empty else "event_time TIMESTAMP, src_host STRING, dst_ip STRING, dst_port INT, bytes_sent BIGINT, user STRING, source STRING, event_type STRING, details STRING, risk STRING, entity STRING, entity_type STRING"

        w = get_workspace_client()
        resp = w.serving_endpoints.query(
            name=LLM_ENDPOINT,
            messages=[
                ChatMessage(
                    role=ChatMessageRole.SYSTEM,
                    content=f"""You are a senior threat hunter and Databricks SQL expert.
Convert the user's hypothesis into a valid Databricks SQL query.
Target table: {table}
Schema:
{schema_str}
Return ONLY the SQL query. No markdown, no explanation, no backticks."""
                ),
                ChatMessage(role=ChatMessageRole.USER, content=hypothesis),
            ],
            max_tokens=600,
        )
        return resp.choices[0].message.content.strip()
    except Exception as e:
        st.warning(f"LLM unavailable ({e}), showing demo SQL.")
        return _demo_sql(table)

def _demo_sql(table: str) -> str:
    return f"""-- Hosts with first-time external comms in 02:00-05:00 UTC
WITH baseline AS (
    SELECT DISTINCT src_host
    FROM {table}
    WHERE dst_ip NOT LIKE '10.%'
      AND dst_ip NOT LIKE '192.168.%'
      AND event_time BETWEEN current_timestamp() - INTERVAL 30 DAY
                         AND current_timestamp() - INTERVAL 7 DAY
),
night_comms AS (
    SELECT src_host, dst_ip, dst_port, bytes_sent, event_time
    FROM {table}
    WHERE dst_ip NOT LIKE '10.%'
      AND dst_ip NOT LIKE '192.168.%'
      AND HOUR(event_time) BETWEEN 2 AND 5
      AND event_time >= current_timestamp() - INTERVAL 7 DAY
)
SELECT
    n.src_host,
    n.dst_ip,
    n.dst_port,
    COUNT(*)          AS connection_count,
    SUM(n.bytes_sent) AS total_bytes,
    MIN(n.event_time) AS first_seen
FROM night_comms n
LEFT JOIN baseline b ON n.src_host = b.src_host
WHERE b.src_host IS NULL
GROUP BY 1, 2, 3
ORDER BY total_bytes DESC"""

# ── Hunt persistence ──────────────────────────────────────────────────────────
def ensure_hunts_table():
    run_sql(f"""
        CREATE TABLE IF NOT EXISTS {HUNTS_TABLE} (
            id       STRING,
            title    STRING,
            status   STRING,
            analyst  STRING,
            tags     STRING,
            note     STRING,
            updated  STRING,
            progress INT
        ) USING DELTA
    """)

def load_hunts() -> pd.DataFrame:
    try:
        df = run_sql(f"SELECT * FROM {HUNTS_TABLE} ORDER BY updated DESC")
        if not df.empty:
            return df
    except Exception:
        pass
    return _demo_hunts_df()

def save_hunt(hunt: dict):
    tags_str = json.dumps(hunt.get("tags", []))
    run_sql(f"""
        MERGE INTO {HUNTS_TABLE} AS t
        USING (SELECT '{hunt["id"]}' AS id) AS s ON t.id = s.id
        WHEN MATCHED THEN UPDATE SET
            title    = '{hunt["title"].replace("'","''")}',
            status   = '{hunt["status"]}',
            analyst  = '{hunt.get("analyst","")}',
            tags     = '{tags_str}',
            note     = '{hunt.get("note","").replace("'","''")}',
            updated  = '{datetime.now().strftime("%Y-%m-%d")}',
            progress = {hunt.get("progress", 0)}
        WHEN NOT MATCHED THEN INSERT
            (id, title, status, analyst, tags, note, updated, progress)
        VALUES (
            '{hunt["id"]}',
            '{hunt["title"].replace("'","''")}',
            '{hunt["status"]}',
            '{hunt.get("analyst","")}',
            '{tags_str}',
            '{hunt.get("note","").replace("'","''")}',
            '{datetime.now().strftime("%Y-%m-%d")}',
            {hunt.get("progress", 0)}
        )
    """)

def _demo_hunts_df() -> pd.DataFrame:
    return pd.DataFrame([
        {"id":"HNT-2026-035","title":"Hosts with first-time external comms in 02:00–05:00 UTC","status":"in_progress","analyst":"m.derela","tags":'["C2 beaconing","network"]',"note":"fin-ws-0471 confirmed malicious. 2 hosts pending.","updated":"2026-03-10","progress":65},
        {"id":"HNT-2026-033","title":"Privilege escalation via scheduled tasks on DC servers","status":"in_progress","analyst":"p.wiśniewski","tags":'["privilege esc","windows"]',"note":"3 DCs with anomalous schtasks.","updated":"2026-03-09","progress":30},
        {"id":"HNT-2026-041","title":"Service accounts authenticating from workstations outside maintenance windows","status":"hypothesis","analyst":"p.wiśniewski","tags":'["lateral movement","auth"]',"note":"","updated":"2026-03-13","progress":0},
        {"id":"HNT-2026-039","title":"Large volume DNS TXT queries — possible DNS tunneling","status":"hypothesis","analyst":"m.derela","tags":'["exfiltration","dns"]',"note":"","updated":"2026-03-12","progress":0},
        {"id":"HNT-2026-028","title":"Encoded PowerShell execution from finance workstations","status":"confirmed","analyst":"m.derela","tags":'["confirmed IOC","IR open"]',"note":"Host isolated. IR-2026-089 opened.","updated":"2026-03-11","progress":100},
        {"id":"HNT-2026-031","title":"Spike in failed SSH attempts on bastion hosts","status":"dismissed","analyst":"p.wiśniewski","tags":'["false positive","network"]',"note":"Vendor scanner. Whitelisted.","updated":"2026-03-10","progress":0},
    ])

def _demo_timeline_df(entity: str) -> pd.DataFrame:
    return pd.DataFrame([
        {"event_time":"2026-03-10 02:14:33","source":"network","event_type":"outbound_connection","details":"dst=185.220.101.47:4444 bytes=1.2MB first_external=true","risk":"HIGH"},
        {"event_time":"2026-03-10 02:13:11","source":"edr","event_type":"process_spawn","details":"explorer.exe → powershell.exe -enc [base64]","risk":"HIGH"},
        {"event_time":"2026-03-10 02:11:44","source":"windows","event_type":"logon","details":"user=j.kowalski unusual_hour=true","risk":"MED"},
        {"event_time":"2026-03-10 02:10:08","source":"dns","event_type":"dns_query","details":"update-cdn.fastly-delivery.net → 185.220.101.47 domain_age=14d","risk":"MED"},
        {"event_time":"2026-03-09 17:42:01","source":"dlp","event_type":"file_access","details":"Q4_2025_forecast.xlsx READ 2.4MB","risk":"LOW"},
        {"event_time":"2026-03-09 14:21:33","source":"edr","event_type":"software_install","details":"7zip-2301.exe via msiexec","risk":"LOW"},
        {"event_time":"2026-03-09 09:03:17","source":"windows","event_type":"logon","details":"from=office-vpn MFA=true","risk":"OK"},
    ])

# ── Sidebar ───────────────────────────────────────────────────────────────────
def sidebar() -> str:
    with st.sidebar:
        st.markdown("### 🔍 ThreatHunt")
        st.caption("on Databricks")
        st.divider()

        page = st.radio(
            "Navigate",
            ["Hunt Workspace", "Entity Timeline", "Hunt Board"],
            label_visibility="collapsed",
        )

        st.divider()
        connected = bool(WAREHOUSE_ID)
        if connected:
            st.success(f"● Warehouse ready", icon="✅")
        else:
            st.warning("No WAREHOUSE_ID — demo mode", icon="⚠️")
        st.caption(f"`{cfg.host[:40]}...`" if cfg.host else "host not set")

    return page

# ── Page: Hunt Workspace ──────────────────────────────────────────────────────
def page_workspace():
    st.title("Hunt Workspace")
    st.caption("Hypothesis-driven investigation · Full Delta history")

    with st.container(border=True):
        st.markdown("**Hypothesis**")
        hypothesis = st.text_area(
            "hypothesis",
            value="Hosts that established outbound connections to external IPs between 02:00–05:00 UTC and had no prior history of external communication in the last 30 days",
            height=80,
            label_visibility="collapsed",
        )
        col_table, col_btn = st.columns([3, 1])
        with col_table:
            table = st.text_input("table", value=EVENTS_TABLE, label_visibility="collapsed")
        with col_btn:
            generate = st.button("Generate SQL →", type="primary", use_container_width=True)

    if generate:
        with st.spinner("Translating hypothesis to SQL..."):
            st.session_state["sql"] = hypothesis_to_sql(hypothesis, table)
        st.session_state["results"] = None
        st.session_state["hypothesis"] = hypothesis

    if "sql" in st.session_state:
        with st.container(border=True):
            st.markdown("**Generated SQL** — edit if needed, then run")
            st.session_state["sql"] = st.text_area(
                "sql_edit",
                value=st.session_state["sql"],
                height=200,
                label_visibility="collapsed",
            )
            col1, col2, col3 = st.columns([1, 1, 3])
            with col1:
                run = st.button("▶ Run query", type="primary")
            with col2:
                save_hyp = st.button("Save hypothesis")
            with col3:
                st.caption(f"model: `{LLM_ENDPOINT}`")

        if run:
            with st.spinner("Running on warehouse..."):
                df = run_sql(st.session_state["sql"])
                if df.empty:
                    df = pd.DataFrame([
                        {"src_host":"fin-ws-0471","dst_ip":"185.220.101.47","dst_port":4444,"connection_count":23,"total_bytes":1258291,"first_seen":"2026-03-10 02:14:33","risk":"HIGH"},
                        {"src_host":"dc-svc-prod-03","dst_ip":"104.21.45.189","dst_port":443,"connection_count":7,"total_bytes":867328,"first_seen":"2026-03-11 03:02:11","risk":"HIGH"},
                        {"src_host":"analytics-node-12","dst_ip":"91.108.4.183","dst_port":443,"connection_count":4,"total_bytes":421888,"first_seen":"2026-03-12 04:51:07","risk":"MED"},
                        {"src_host":"fin-ws-0388","dst_ip":"172.67.68.22","dst_port":80,"connection_count":3,"total_bytes":205824,"first_seen":"2026-03-12 02:38:44","risk":"MED"},
                        {"src_host":"kafka-broker-02","dst_ip":"13.32.204.14","dst_port":443,"connection_count":2,"total_bytes":90112,"first_seen":"2026-03-13 04:12:01","risk":"LOW"},
                    ])
                st.session_state["results"] = df

        if save_hyp:
            h = st.session_state.get("hypothesis", hypothesis)
            hunt = {
                "id": f"HNT-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
                "title": h[:120],
                "status": "hypothesis",
                "analyst": "current_user",
                "tags": [],
                "note": "Saved from Hunt Workspace.",
                "updated": datetime.now().strftime("%Y-%m-%d"),
                "progress": 0,
            }
            save_hunt(hunt)
            st.success(f"Saved as {hunt['id']}")

    if "results" in st.session_state and st.session_state["results"] is not None:
        df = st.session_state["results"]
        st.markdown(f"**Results** — `{len(df)}` rows")

        cols_to_show = [c for c in df.columns if c != "risk"]
        display_df = df[cols_to_show].copy()
        st.dataframe(display_df, use_container_width=True, hide_index=True)

        if "src_host" in df.columns:
            st.markdown("**Pivot to Entity Timeline:**")
            host_cols = st.columns(min(len(df), 5))
            for i, (_, row) in enumerate(df.head(5).iterrows()):
                with host_cols[i]:
                    if st.button(f"→ {row['src_host']}", key=f"pivot_{i}"):
                        st.session_state["timeline_entity"] = row["src_host"]
                        st.session_state["timeline_type"]   = "host"
                        st.rerun()

        col_dl, col_save = st.columns([1, 1])
        with col_dl:
            st.download_button(
                "⬇ Export CSV",
                df.to_csv(index=False),
                file_name=f"hunt_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
            )
        with col_save:
            if st.button("📋 Save to Hunt Board"):
                hunt = {
                    "id": f"HNT-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
                    "title": st.session_state.get("hypothesis", "Hunt")[:120],
                    "status": "hypothesis",
                    "analyst": "current_user",
                    "tags": [],
                    "note": f"{len(df)} rows matched.",
                    "updated": datetime.now().strftime("%Y-%m-%d"),
                    "progress": 0,
                }
                save_hunt(hunt)
                st.success(f"Saved as {hunt['id']}")

# ── Page: Entity Timeline ─────────────────────────────────────────────────────
def page_timeline():
    st.title("Entity Timeline")
    st.caption("Full event history across all sources · pivot on any entity")

    default_entity = st.session_state.pop("timeline_entity", "fin-ws-0471")
    default_type   = st.session_state.pop("timeline_type", "host")

    col1, col2, col3, col4, col5 = st.columns([2, 1, 1, 1, 1])
    with col1:
        entity = st.text_input("Entity", value=default_entity)
    with col2:
        etype  = st.selectbox("Type", ["host","user","ip","process"], index=["host","user","ip","process"].index(default_type))
    with col3:
        dfrom  = st.date_input("From", value=datetime.now() - timedelta(days=7))
    with col4:
        dto    = st.date_input("To",   value=datetime.now())
    with col5:
        st.markdown("<br>", unsafe_allow_html=True)
        load   = st.button("Load", type="primary", use_container_width=True)

    if load or default_entity != "fin-ws-0471":
        df = run_sql(f"""
            SELECT event_time, source, event_type, details, risk
            FROM {EVENTS_TABLE}
            WHERE entity = '{entity}'
              AND entity_type = '{etype}'
              AND event_time BETWEEN '{dfrom}' AND '{dto}'
            ORDER BY event_time DESC
            LIMIT 500
        """)
        if df.empty:
            df = _demo_timeline_df(entity)

        high = len(df[df["risk"] == "HIGH"]) if "risk" in df.columns else 0
        med  = len(df[df["risk"] == "MED"])  if "risk" in df.columns else 0

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Entity",       entity)
        c2.metric("Total events", len(df))
        c3.metric("High risk",    high, delta=f"{med} medium", delta_color="inverse")
        c4.metric("Sources",      df["source"].nunique() if "source" in df.columns else "—")

        st.divider()

        if "source" in df.columns:
            sources = ["All"] + sorted(df["source"].unique().tolist())
            src_filter = st.pills("Source", sources, default="All")
            if src_filter and src_filter != "All":
                df = df[df["source"] == src_filter]

        RISK_ICON = {"HIGH": "🔴", "MED": "🟡", "LOW": "🔵", "OK": "⚪"}
        SRC_ICON  = {"network":"🌐","edr":"🛡️","windows":"🖥️","dns":"📡","dlp":"📁","proxy":"🔀"}

        if "event_time" in df.columns:
            df["_day"] = df["event_time"].astype(str).str[:10]
            for day, group in df.groupby("_day", sort=False):
                with st.expander(f"📅 {day} — {len(group)} events", expanded=(day == df["_day"].iloc[0])):
                    for _, row in group.iterrows():
                        risk = row.get("risk", "OK")
                        src  = row.get("source", "")
                        col_time, col_src, col_content, col_risk = st.columns([2, 1, 5, 1])
                        with col_time:
                            st.caption(str(row.get("event_time",""))[:19])
                        with col_src:
                            st.caption(f"{SRC_ICON.get(src,'')} `{src}`")
                        with col_content:
                            st.markdown(f"**{row.get('event_type','').replace('_',' ')}**")
                            st.caption(str(row.get("details","")))
                        with col_risk:
                            st.markdown(f"{RISK_ICON.get(risk,'⚪')} `{risk}`")
        else:
            st.dataframe(df, use_container_width=True, hide_index=True)

# ── Page: Hunt Board ──────────────────────────────────────────────────────────
def page_board():
    st.title("Hunt Board")
    st.caption("Active investigations · move hunts between stages")

    col_hdr, col_btn = st.columns([4, 1])
    with col_btn:
        new = st.button("+ New hunt", type="primary", use_container_width=True)

    if new or st.session_state.get("show_new_form"):
        st.session_state["show_new_form"] = True
        with st.form("new_hunt", border=True):
            st.markdown("**New hunt**")
            c1, c2, c3 = st.columns([3, 2, 1])
            with c1: title   = st.text_input("Title / hypothesis")
            with c2: tags    = st.text_input("Tags", placeholder="lateral movement, network")
            with c3: analyst = st.text_input("Analyst", value="m.derela")
            if st.form_submit_button("Create", type="primary") and title:
                hunt = {
                    "id":       f"HNT-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
                    "title":    title,
                    "status":   "hypothesis",
                    "analyst":  analyst,
                    "tags":     [t.strip() for t in tags.split(",") if t.strip()],
                    "note":     "",
                    "updated":  datetime.now().strftime("%Y-%m-%d"),
                    "progress": 0,
                }
                save_hunt(hunt)
                st.session_state["show_new_form"] = False
                st.rerun()

    hunts_df = load_hunts()

    STATUSES = [
        ("hypothesis",  "💭 Hypothesis"),
        ("in_progress", "🔄 In Progress"),
        ("confirmed",   "🔴 Confirmed"),
        ("dismissed",   "✅ Dismissed"),
    ]

    cols = st.columns(4)
    for col, (status, label) in zip(cols, STATUSES):
        subset = hunts_df[hunts_df["status"] == status] if "status" in hunts_df.columns else pd.DataFrame()
        with col:
            st.markdown(f"**{label}** `{len(subset)}`")
            st.divider()

            for _, row in subset.iterrows():
                with st.container(border=True):
                    st.caption(f"`{row['id']}`  ·  {row.get('updated','')}")
                    st.markdown(f"**{str(row['title'])[:80]}{'…' if len(str(row['title']))>80 else ''}**")

                    try:
                        tags = json.loads(row.get("tags", "[]"))
                        if tags:
                            st.caption("  ".join(f"`{t}`" for t in tags))
                    except Exception:
                        pass

                    prog = int(row.get("progress", 0))
                    if status == "in_progress" and prog > 0:
                        st.progress(prog / 100)

                    note = str(row.get("note",""))
                    if note:
                        st.caption(note[:100])

                    st.caption(f"👤 {row.get('analyst','')}")

                    NEXT = {
                        "hypothesis":  "in_progress",
                        "in_progress": "confirmed",
                    }
                    NEXT_LABEL = {
                        "hypothesis":  "→ Start",
                        "in_progress": "→ Confirm",
                    }
                    btn_cols = st.columns(2)
                    if status in NEXT:
                        with btn_cols[0]:
                            if st.button(NEXT_LABEL[status], key=f"next_{row['id']}", use_container_width=True):
                                save_hunt({**row.to_dict(), "status": NEXT[status], "tags": json.loads(row.get("tags","[]"))})
                                st.rerun()
                        with btn_cols[1]:
                            if st.button("Dismiss", key=f"dis_{row['id']}", use_container_width=True):
                                save_hunt({**row.to_dict(), "status": "dismissed", "tags": json.loads(row.get("tags","[]"))})
                                st.rerun()

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    page = sidebar()
    if page == "Hunt Workspace":
        page_workspace()
    elif page == "Entity Timeline":
        page_timeline()
    elif page == "Hunt Board":
        page_board()

if __name__ == "__main__":
    main()
