import streamlit as st
import pandas as pd
import requests
import plotly.express as px
from datetime import datetime, timezone, timedelta

st.set_page_config(
    page_title="Real-Time SOC | Security Operations Center",
    page_icon="🛡️",
    layout="wide"
)

ES_URL = "http://localhost:9200"

st.markdown("""
<style>
.main {background-color: #0b1120;}
[data-testid="stMetric"] {
    background: #17243a;
    padding: 18px;
    border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)


def get_events(index):
    try:
        response = requests.get(
            f"{ES_URL}/{index}/_search",
            params={"size": 500, "sort": "@timestamp:desc"},
            timeout=5
        )
        response.raise_for_status()
        records = response.json()["hits"]["hits"]
        return [item["_source"] for item in records]
    except requests.RequestException:
        return []


def normalise(events, source):
    rows = []
    for event in events:
        rows.append({
            "Time": event.get("@timestamp", ""),
            "Event": event.get(
                "event_type",
                event.get("event", {}).get("action", "Unknown")
            ),
            "Source IP": event.get(
                "source_ip",
                event.get("source", {}).get("ip", "N/A")
            ),
            "Host": event.get("host", {}).get(
                "name", event.get("host", "N/A")
            ),
            "Severity": event.get("severity", "Unspecified"),
            "Phase": event.get("phase", "General"),
            "Message": event.get("message", ""),
            "Dataset": source
        })
    return rows


def demo_data():
    now = datetime.now(timezone.utc)

    events = [
        ("login_failure", "192.168.1.50", "WORKSTATION-01",
         "High", "Authentication", "Multiple failed login attempts"),
        ("login_failure", "192.168.1.50", "WORKSTATION-01",
         "High", "Authentication", "Repeated login failure"),
        ("login_failure", "192.168.1.51", "WORKSTATION-02",
         "Medium", "Authentication", "Unsuccessful login attempt"),
        ("powershell_execution", "192.168.1.105", "WORKSTATION-01",
         "High", "Execution", "Suspicious PowerShell activity"),
        ("unusual_dns_activity", "192.168.1.105", "WORKSTATION-01",
         "High", "Possible Exfiltration", "Unusual DNS query activity"),
        ("scheduled_task_created", "192.168.1.105", "WORKSTATION-01",
         "High", "Persistence", "New scheduled task detected"),
        ("privilege_change", "192.168.1.105", "WORKSTATION-01",
         "Critical", "Privilege Escalation", "Privilege change observed"),
        ("internal_connection", "192.168.1.105", "WORKSTATION-01",
         "Medium", "Lateral Movement", "Unusual internal connection")
    ]

    rows = []
    for i, event in enumerate(events):
        event_type, ip, host, severity, phase, message = event
        rows.append({
            "Time": now - timedelta(minutes=i * 12),
            "Event": event_type,
            "Source IP": ip,
            "Host": host,
            "Severity": severity,
            "Phase": phase,
            "Message": message,
            "Dataset": (
                "SIEM Logs" if i < 3 else "APT Simulation"
            )
        })

    return pd.DataFrame(rows)


st.title("🛡️ Real-Time Security Operations Center")
st.caption(
    "Centralised security monitoring, threat detection "
    "and incident investigation"
)

if st.button("🔄 Refresh security data"):
    st.cache_data.clear()


@st.cache_data(ttl=10)
def load_data():
    security = normalise(get_events("security-logs"), "SIEM Logs")
    apt = normalise(get_events("apt-lab-events"), "APT Simulation")

    if security or apt:
        return pd.DataFrame(security + apt), "Local Elasticsearch"

    return demo_data(), "Synthetic demonstration data"


df, data_source = load_data()

if data_source == "Synthetic demonstration data":
    st.info(
        "Demo mode: displaying synthetic security events because "
        "the local Elasticsearch service is unavailable."
    )

df["Time"] = pd.to_datetime(df["Time"], errors="coerce", utc=True)
df = df.dropna(subset=["Time"])

total = len(df)
failed = (df["Event"] == "login_failure").sum()
powershell = (df["Event"] == "powershell_execution").sum()
dns = (df["Event"] == "unusual_dns_activity").sum()

st.markdown("### Security Overview")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Events", total)
c2.metric("Failed Logins", int(failed))
c3.metric("PowerShell Events", int(powershell))
c4.metric("Suspicious DNS Events", int(dns))

st.divider()

overview, investigation, apt_tab, tasks = st.tabs([
    "📊 SIEM Monitoring",
    "🔎 Event Investigation",
    "⚠️ APT Attack Timeline",
    "📋 Internship Modules"
])

with overview:
    st.subheader("Security Event Distribution")

    counts = df["Event"].value_counts().reset_index()
    counts.columns = ["Event Type", "Count"]

    fig = px.bar(
        counts,
        x="Event Type",
        y="Count",
        color="Event Type",
        template="plotly_dark"
    )

    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Recent Security Events")
    st.dataframe(
        df.sort_values("Time", ascending=False),
        use_container_width=True,
        hide_index=True
    )

with investigation:
    st.subheader("Investigate Security Events")

    event_types = ["All"] + sorted(
        df["Event"].dropna().unique().tolist()
    )
    selected = st.selectbox("Filter by event type", event_types)

    filtered = df if selected == "All" else df[
        df["Event"] == selected
    ]

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("Source IP Analysis")
    ips = df[df["Source IP"] != "N/A"]["Source IP"].value_counts()

    if not ips.empty:
        st.bar_chart(ips)
    else:
        st.info("No source IP information is available.")

with apt_tab:
    st.subheader("Multi-Stage APT Simulation")

    apt_events = df[
        df["Dataset"] == "APT Simulation"
    ].sort_values("Time")

    if not apt_events.empty:
        st.dataframe(
            apt_events[
                ["Time", "Event", "Phase", "Severity", "Message"]
            ],
            use_container_width=True,
            hide_index=True
        )
        st.info(
            "These are simulated lab events, not evidence of a real attack."
        )
    else:
        st.info("No APT simulation events found.")

with tasks:
    st.subheader("Internship Task Modules")

    modules = [
        ("01", "Hawk Eye", "Network forensics and traffic investigation"),
        ("02", "SIEM", "Security log analysis and detection"),
        ("03", "Red Team", "Attack simulation and security testing"),
        ("04", "Blue Team", "Threat monitoring and incident response"),
        ("05", "SIEM Dashboard", "Visual security analytics"),
        ("06", "APT Simulation", "Multi-stage attack investigation")
    ]

    for number, name, description in modules:
        st.markdown(f"**Task {number}: {name}**")
        st.caption(description)
        st.divider()

st.caption(
    f"Last dashboard load: {datetime.now().strftime('%d %b %Y, %H:%M:%S')} | "
    f"Data source: {data_source}"
)