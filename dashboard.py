import json
import pandas as pd
import streamlit as st
from loganalyzer import LogAnalyzer
from threat_detection import AdvancedThreatDetector
from utils import generate_comprehensive_report

st.set_page_config(
    page_title="CyberLog Sentinel",
    page_icon="🛡️",
    layout="wide"
)

def run_analysis(log_file_path="sample.log"):
    """
    Run log analysis and return analyzer, detector, and comprehensive report.
    """
    log_analyzer = LogAnalyzer(log_file_path)
    log_analyzer.parse_log_file()

    threat_detector = AdvancedThreatDetector(log_analyzer.log_entries)
    report = generate_comprehensive_report(log_analyzer, threat_detector)

    return log_analyzer, threat_detector, report


def create_threat_score_dataframe(report):
    """
    Convert IP threat score data into a DataFrame for dashboard display.
    """
    rows = []

    for ip, details in report["ip_threat_scores"].items():
        rows.append({
            "IP Address": ip,
            "Threat Score": details.get("threat_score", 0),
            "Severity": details.get("severity", "Unknown"),
            "Country": details.get("geolocation", {}).get("country", "Unknown"),
            "City": details.get("geolocation", {}).get("city", "Unknown")
        })

    return pd.DataFrame(rows)


def create_attack_pattern_dataframe(report):
    """
    Convert web attack pattern data into a DataFrame.
    """
    rows = []

    for ip, attacks in report.get("web_attack_patterns", {}).items():
        for attack in attacks:
            rows.append({
                "IP Address": ip,
                "Attack Pattern": attack
            })

    return pd.DataFrame(rows)


def main():
    st.title("🛡️ CyberLog Sentinel")
    st.subheader("Python Security Log Analyzer & SOC-Style Threat Dashboard")

    st.write(
        "CyberLog Sentinel analyzes web server logs, detects failed login activity, "
        "identifies web attack patterns, calculates IP threat scores, and generates security reports."
    )

    uploaded_file = st.file_uploader("Upload a log file", type=["log", "txt"])

    if uploaded_file is not None:
        log_file_path = "uploaded_log.log"

        with open(log_file_path, "wb") as f:
            f.write(uploaded_file.getbuffer())

        st.success("Log file uploaded successfully.")
    else:
        log_file_path = "sample.log"
        st.info("Using default sample.log file.")

    if st.button("Run Security Analysis"):
        log_analyzer, threat_detector, report = run_analysis(log_file_path)

        st.success("Analysis completed successfully.")

        summary = report["summary"]
        suspicious_activity = report["suspicious_activity"]

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Requests", summary["total_requests"])
        col2.metric("Unique IPs", summary["unique_ips"])
        col3.metric("Most Active IP", summary["most_active_ip"])
        col4.metric("High-Risk IPs", len(suspicious_activity["high_risk_ips"]))

        st.divider()

        st.subheader("📌 IP Request Counts")
        ip_df = pd.DataFrame(
            list(log_analyzer.ip_requests.items()),
            columns=["IP Address", "Request Count"]
        ).sort_values(by="Request Count", ascending=False)

        st.bar_chart(ip_df.set_index("IP Address"))

        st.subheader("🌐 Endpoint Access Counts")
        endpoint_df = pd.DataFrame(
            list(log_analyzer.endpoint_counts.items()),
            columns=["Endpoint", "Access Count"]
        ).sort_values(by="Access Count", ascending=False)

        st.bar_chart(endpoint_df.set_index("Endpoint"))

        st.subheader("🔢 HTTP Status Code Summary")
        status_df = pd.DataFrame(
            list(log_analyzer.status_code_counts.items()),
            columns=["Status Code", "Count"]
        ).sort_values(by="Status Code")

        st.dataframe(status_df, use_container_width=True)

        st.subheader("🚨 Suspicious Failed Login Activity")
        failed_login_df = pd.DataFrame(
            list(log_analyzer.failed_login_attempts.items()),
            columns=["IP Address", "Failed Login Count"]
        ).sort_values(by="Failed Login Count", ascending=False)

        st.dataframe(failed_login_df, use_container_width=True)

        st.subheader("🧪 Web Attack Patterns")
        attack_df = create_attack_pattern_dataframe(report)

        if not attack_df.empty:
            st.dataframe(attack_df, use_container_width=True)
        else:
            st.info("No web attack patterns detected.")

        st.subheader("🛡️ IP Threat Scores")
        threat_score_df = create_threat_score_dataframe(report)
        threat_score_df = threat_score_df.sort_values(by="Threat Score", ascending=False)

        st.dataframe(threat_score_df, use_container_width=True)

        st.subheader("📊 JSON Report Preview")
        st.json(report)

        st.download_button(
            label="Download JSON Report",
            data=json.dumps(report, indent=2),
            file_name="comprehensive_log_report.json",
            mime="application/json"
        )


if __name__ == "__main__":
    main()