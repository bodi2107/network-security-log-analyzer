import argparse
import os
from collections import defaultdict, Counter


def read_logs(file_path):
    """
    Reads log file and returns list of (ip, port) tuples
    """
    connections = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            parts = line.split()

            if len(parts) != 2:
                continue

            ip, port = parts

            try:
                port = int(port)
            except ValueError:
                continue

            connections.append((ip, port))

    return connections


def calculate_ip_statistics(connections):
    return Counter(ip for ip, _ in connections)


def calculate_port_statistics(connections):
    return Counter(port for _, port in connections)


def detect_suspicious_ips(ip_counter, threshold=10):
    suspicious = []

    for ip, count in ip_counter.items():
        if count >= threshold:
            suspicious.append((ip, count))

    return suspicious


def detect_port_scanning(connections, threshold=5):
    ip_ports = defaultdict(set)

    for ip, port in connections:
        ip_ports[ip].add(port)

    scanning = []

    for ip, ports in ip_ports.items():
        if len(ports) >= threshold:
            scanning.append((ip, len(ports)))

    return scanning


def print_ip_statistics(ip_counter):
    print("\n=== IP statistics ===")

    for ip, count in ip_counter.items():
        print(f"{ip} — {count} connections")


def print_top_ips(ip_counter, top=5):
    print("\n=== Top active IP ===")

    for ip, count in ip_counter.most_common(top):
        print(f"{ip} — {count}")


def print_top_ports(port_counter, top=5):
    print("\n=== Top ports ===")

    for port, count in port_counter.most_common(top):
        print(f"{port} — {count} connections")


def print_suspicious_activity(suspicious_ips, scanning_ips):
    print("\n=== Suspicious activity ===")

    if not suspicious_ips and not scanning_ips:
        print("No suspicious activity detected")
        return

    for ip, count in suspicious_ips:
        print(f"[ALERT] High connection volume from {ip} ({count})")

    for ip, ports in scanning_ips:
        print(f"[ALERT] Possible port scanning from {ip} ({ports} ports)")


def main():

    parser = argparse.ArgumentParser(
        description="Network Security Log Analyzer"
    )

    parser.add_argument(
        "--file",
        required=True,
        help="Path to log file"
    )

    args = parser.parse_args()

    base_dir = os.path.dirname(__file__)
    file_path = os.path.join(base_dir, args.file)

    connections = read_logs(file_path)

    ip_stats = calculate_ip_statistics(connections)
    port_stats = calculate_port_statistics(connections)

    suspicious_ips = detect_suspicious_ips(ip_stats)
    scanning_ips = detect_port_scanning(connections)

    print_ip_statistics(ip_stats)
    print_top_ips(ip_stats)
    print_top_ports(port_stats)
    print_suspicious_activity(suspicious_ips, scanning_ips)


if __name__ == "__main__":
    main()