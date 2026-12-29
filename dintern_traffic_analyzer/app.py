import streamlit as st
import pandas as pd
from traffic_analyzer import analyze_packets, read_pcap_bytes, report_csv, report_json

st.set_page_config(page_title="Network Traffic Analyzer", page_icon="📡", layout="wide")
st.title("📡 Network Traffic Analyzer")
st.write("Analyze an offline PCAP/PCAPNG file for defensive monitoring and lab learning.")
st.info("Offline analysis only: this app does not capture live traffic. Use synthetic captures or files you are authorized to analyze. Uploaded data is processed in memory and is not saved by this app.")
uploaded = st.file_uploader("Upload an offline PCAP or PCAPNG file", type=["pcap", "pcapng"])
threshold = st.number_input("Unusual-volume threshold (packets per source IP)", min_value=1, max_value=1000000, value=100, step=10, help="A source is flagged only when its count is greater than this threshold.")
if uploaded is not None and st.button("Analyze capture", type="primary"):
    try:
        packets = read_pcap_bytes(uploaded.getvalue())
        st.session_state["traffic_summary"] = analyze_packets(packets, int(threshold))
        st.success("Capture analyzed successfully.")
    except ValueError as error:
        st.error(str(error))
summary = st.session_state.get("traffic_summary")
if summary:
    st.subheader("Capture overview")
    a, b, c = st.columns(3)
    a.metric("Total packets", f"{summary['total_packets']:,}")
    b.metric("Captured bytes", f"{summary['total_bytes']:,}")
    c.metric("Flagged source IPs", len(summary["flagged_sources"]))
    st.subheader("Protocol distribution")
    protocols = summary["protocol_counts"]
    if protocols:
        st.bar_chart(pd.DataFrame({"Packets": list(protocols.values())}, index=list(protocols.keys())))
        st.dataframe(pd.DataFrame([{"Protocol": k, "Packets": v} for k, v in protocols.items()]), use_container_width=True, hide_index=True)
    left, right = st.columns(2)
    with left:
        st.subheader("Source addresses")
        st.dataframe(pd.DataFrame([{"Source IP": k, "Packets": v} for k, v in summary["source_counts"].items()]), use_container_width=True, hide_index=True)
    with right:
        st.subheader("Destination addresses")
        st.dataframe(pd.DataFrame([{"Destination IP": k, "Packets": v} for k, v in summary["destination_counts"].items()]), use_container_width=True, hide_index=True)
    st.subheader("Unusual traffic volume")
    st.caption(f"Rule: flag a source IP if it sends more than {summary['volume_threshold']} packets in this capture. This is a heuristic, not proof of malicious activity.")
    if summary["flagged_sources"]:
        st.warning("One or more source addresses exceeded the threshold.")
        st.dataframe(pd.DataFrame(summary["flagged_sources"]), use_container_width=True, hide_index=True)
    else:
        st.success("No source IP exceeded the configured threshold.")
    st.subheader("Source-to-destination pairs")
    st.dataframe(pd.DataFrame(summary["source_destination_pairs"][:20]), use_container_width=True, hide_index=True)
    st.subheader("Export report")
    st.download_button("Download JSON report", report_json(summary), "traffic_analysis_report.json", "application/json")
    st.download_button("Download CSV report", report_csv(summary), "traffic_analysis_report.csv", "text/csv")
else:
    st.warning("Upload a lab PCAP file and select Analyze capture to view the report.")
st.divider()
st.caption("Educational defensive-monitoring tool. Interpret alerts in context.")
