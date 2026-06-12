import re
import csv
from collections import defaultdict
from urllib.parse import unquote


class LogAnalyzer:
    def __init__(self, log_file_path='sample.log'):
        """
        Initialize the LogAnalyzer with the log file path.

        Args:
            log_file_path (str): Path to the log file to analyze
        """
        self.log_file_path = log_file_path
        self.log_entries = []
        self.ip_requests = defaultdict(int)
        self.endpoint_counts = defaultdict(int)
        self.failed_login_attempts = defaultdict(int)
        self.status_code_counts = defaultdict(int)
        self.attack_patterns = defaultdict(list)

    def detect_web_attack_patterns(self, endpoint, extra_info=""):
        """
        Detect common web attack patterns from endpoint and request data.
        """
        decoded_endpoint = unquote(endpoint).lower()
        request_text = f"{decoded_endpoint} {extra_info or ''}".lower()

        attack_patterns = []

        sql_injection_patterns = [
            "' or 1=1",
            "union select",
            "drop table",
            "--",
            "'--",
            "admin'--",
            "select * from",
            "information_schema"
        ]

        directory_traversal_patterns = [
            "../",
            "..\\",
            "/etc/passwd",
            "boot.ini",
            "%2e%2e",
            "..%2f"
        ]

        xss_patterns = [
            "<script",
            "javascript:",
            "onerror=",
            "alert("
        ]

        command_injection_patterns = [
            ";cat",
            ";ls",
            "|whoami",
            "&&",
            "cmd.exe",
            "/bin/bash"
        ]

        for pattern in sql_injection_patterns:
            if pattern in request_text:
                attack_patterns.append("SQL Injection")

        for pattern in directory_traversal_patterns:
            if pattern in request_text:
                attack_patterns.append("Directory Traversal")

        for pattern in xss_patterns:
            if pattern in request_text:
                attack_patterns.append("Cross-Site Scripting")

        for pattern in command_injection_patterns:
            if pattern in request_text:
                attack_patterns.append("Command Injection")

        return list(set(attack_patterns))

    def parse_log_file(self):
        """
        Parse the log file and extract relevant information.
        """
        with open(self.log_file_path, 'r') as log_file:
            for line in log_file:
                match = re.match(
                    r'(\S+) .* \[(.+)\] "(\w+) (/\S*) HTTP/\d\.\d" (\d+) \d+ ?(.*)?',
                    line.strip()
                )

                if match:
                    ip_address, timestamp, method, endpoint, status_code, extra_info = match.groups()

                    self.ip_requests[ip_address] += 1
                    self.endpoint_counts[endpoint] += 1
                    self.status_code_counts[status_code] += 1

                    detected_attacks = self.detect_web_attack_patterns(endpoint, extra_info)

                    is_failed_login = status_code == '401' or (
                        extra_info and 'Invalid credentials' in extra_info
                    )

                    if is_failed_login:
                        self.failed_login_attempts[ip_address] += 1

                    for attack in detected_attacks:
                        self.attack_patterns[ip_address].append(attack)

                    self.log_entries.append({
                        'ip': ip_address,
                        'timestamp': timestamp,
                        'method': method,
                        'endpoint': endpoint,
                        'status_code': status_code,
                        'is_failed_login': is_failed_login,
                        'extra_info': extra_info,
                        'attack_patterns': detected_attacks
                    })

    def identify_suspicious_activity(self, threshold=3):
        """
        Identify IPs with suspicious login activity.
        """
        return {
            ip: count
            for ip, count in self.failed_login_attempts.items()
            if count > threshold
        }

    def generate_report(self):
        """
        Generate a comprehensive report of log analysis.
        """
        print("\n🔍 Log Analysis Report 🔍")
        print("-" * 40)

        print("\nIP Request Counts:")
        for ip, count in sorted(self.ip_requests.items(), key=lambda x: x[1], reverse=True):
            print(f"{ip:<20} {count}")

        print("\nMost Frequently Accessed Endpoint:")
        most_accessed_endpoint = max(self.endpoint_counts.items(), key=lambda x: x[1])
        print(f"{most_accessed_endpoint[0]} (Accessed {most_accessed_endpoint[1]} times)")

        print("\nSuspicious Activity Detected:")
        suspicious_ips = self.identify_suspicious_activity()

        if suspicious_ips:
            for ip, count in sorted(suspicious_ips.items(), key=lambda x: x[1], reverse=True):
                print(f"{ip:<20} {count} failed login attempts")
        else:
            print("No suspicious IPs detected.")

        print("\nHTTP Status Code Summary:")
        for status, count in sorted(self.status_code_counts.items()):
            print(f"{status:<10} {count}")

        print("\nWeb Attack Patterns Detected:")
        if self.attack_patterns:
            for ip, attacks in self.attack_patterns.items():
                attack_summary = defaultdict(int)

                for attack in attacks:
                    attack_summary[attack] += 1

                print(f"\nIP: {ip}")
                for attack, count in attack_summary.items():
                    print(f"  {attack}: {count} occurrence(s)")
        else:
            print("No web attack patterns detected.")

    def save_results_to_csv(self, output_file='log_analysis_results.csv'):
        """
        Save analysis results to a CSV file.
        """
        with open(output_file, 'w', newline='') as csvfile:
            csv_writer = csv.writer(csvfile)

            csv_writer.writerow(['Requests per IP'])
            csv_writer.writerow(['IP Address', 'Request Count'])

            for ip, count in sorted(self.ip_requests.items(), key=lambda x: x[1], reverse=True):
                csv_writer.writerow([ip, count])

            csv_writer.writerow([])
            csv_writer.writerow(['Most Accessed Endpoint'])
            csv_writer.writerow(['Endpoint', 'Access Count'])

            most_accessed = max(self.endpoint_counts.items(), key=lambda x: x[1])
            csv_writer.writerow(most_accessed)

            csv_writer.writerow([])
            csv_writer.writerow(['Suspicious Activity'])
            csv_writer.writerow(['IP Address', 'Failed Login Count'])

            suspicious_ips = self.identify_suspicious_activity()

            for ip, count in sorted(suspicious_ips.items(), key=lambda x: x[1], reverse=True):
                csv_writer.writerow([ip, count])

            csv_writer.writerow([])
            csv_writer.writerow(['HTTP Status Code Summary'])
            csv_writer.writerow(['Status Code', 'Count'])

            for status, count in sorted(self.status_code_counts.items()):
                csv_writer.writerow([status, count])

            csv_writer.writerow([])
            csv_writer.writerow(['Web Attack Patterns'])
            csv_writer.writerow(['IP Address', 'Attack Type', 'Count'])

            for ip, attacks in self.attack_patterns.items():
                attack_summary = defaultdict(int)

                for attack in attacks:
                    attack_summary[attack] += 1

                for attack, count in attack_summary.items():
                    csv_writer.writerow([ip, attack, count])

        print(f"\nResults saved to {output_file}")