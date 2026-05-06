#!/usr/bin/env python3

import argparse
import concurrent.futures
import ipaddress
import socket
import sys
from datetime import datetime

import scapy.all as scapy


def _resolve_host(target: str) -> str:
    """Resolve a host name or IP string to an IPv4 address."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve target: {target}") from exc


def discover_hosts(cidr: str, timeout: float) -> list[dict[str, str]]:
    """Perform ARP discovery on a CIDR range."""
    network = ipaddress.ip_network(cidr, strict=False)
    packet = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=str(network))
    answered, _ = scapy.srp(packet, timeout=timeout, verbose=False)

    clients: list[dict[str, str]] = []
    for _, response in answered:
        client = {"ip": response.psrc, "mac": response.hwsrc, "hostname": "Unknown"}
        try:
            client["hostname"] = socket.gethostbyaddr(client["ip"])[0]
        except socket.herror:
            pass
        clients.append(client)

    clients.sort(key=lambda entry: tuple(int(part) for part in entry["ip"].split(".")))
    return clients


def print_discovery_results(clients: list[dict[str, str]]) -> None:
    if not clients:
        print("No active hosts discovered.")
        return

    print(f"{'IP':<18}{'MAC':<20}Hostname")
    print("-" * 70)
    for client in clients:
        print(f"{client['ip']:<18}{client['mac']:<20}{client['hostname']}")


def _scan_port(target_ip: str, port: int, timeout: float) -> tuple[int, str, str, bool]:
    """Scan a single TCP port and attempt service/banner detection."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target_ip, port))
        if result != 0:
            return port, "", "", False

        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"

        banner = ""
        try:
            banner = sock.recv(1024).decode(errors="ignore").strip()
        except OSError:
            pass
        return port, service, banner, True
    except OSError:
        return port, "", "", False
    finally:
        sock.close()


def port_scan(target: str, start_port: int, end_port: int, workers: int, timeout: float) -> list[tuple[int, str, str, bool]]:
    """Scan a TCP port range and return open-port details."""
    if start_port < 1 or end_port > 65535 or start_port > end_port:
        raise ValueError("Port range must be within 1-65535 and start <= end")

    target_ip = _resolve_host(target)
    ports = range(start_port, end_port + 1)
    results: list[tuple[int, str, str, bool]] = []

    print(f"Target: {target} ({target_ip})")
    print(f"Scanning {len(list(ports))} ports with {workers} workers...")

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(_scan_port, target_ip, port, timeout): port
            for port in range(start_port, end_port + 1)
        }
        total = len(futures)
        for idx, future in enumerate(concurrent.futures.as_completed(futures), start=1):
            results.append(future.result())
            sys.stdout.write(f"\rProgress: {idx}/{total} ports")
            sys.stdout.flush()

    sys.stdout.write("\n")
    results.sort(key=lambda item: item[0])
    return [item for item in results if item[3]]


def print_port_results(results: list[tuple[int, str, str, bool]]) -> None:
    if not results:
        print("No open ports found in the selected range.")
        return

    print(f"{'Port':<8}{'Service':<15}Status")
    print("-" * 50)
    for port, service, banner, _ in results:
        print(f"{port:<8}{service:<15}open")
        if banner:
            for line in banner.splitlines():
                print(f"{'':<8}{line}")


def start_sniffer(interface: str | None, packet_count: int, bpf_filter: str, output_file: str | None) -> None:
    """Start packet capture and print concise summaries."""
    captured = 0

    def on_packet(packet):
        nonlocal captured
        captured += 1
        timestamp = datetime.now().strftime("%H:%M:%S")
        summary = f"[{timestamp}] {packet.summary()}"
        print(summary)
        if output_file:
            with open(output_file, "a", encoding="utf-8") as handle:
                handle.write(summary + "\n")

    print("Starting packet sniffer. Press Ctrl+C to stop.")
    if output_file:
        print(f"Logging packet summaries to: {output_file}")

    scapy.sniff(
        iface=interface,
        filter=bpf_filter if bpf_filter else None,
        prn=on_packet,
        store=False,
        count=packet_count if packet_count > 0 else 0,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network_toolkit",
        description="Unified network scanner and monitor toolkit",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    discover_parser = subparsers.add_parser("discover", help="Discover active hosts on a CIDR network")
    discover_parser.add_argument("cidr", help="Network range in CIDR notation (example: 192.168.1.0/24)")
    discover_parser.add_argument("--timeout", type=float, default=1.0, help="ARP response timeout in seconds")

    port_parser = subparsers.add_parser("portscan", help="Scan TCP ports on a host")
    port_parser.add_argument("target", help="Target host or IPv4 address")
    port_parser.add_argument("start_port", type=int, help="Start port")
    port_parser.add_argument("end_port", type=int, help="End port")
    port_parser.add_argument("--workers", type=int, default=300, help="Concurrent worker threads")
    port_parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds")

    sniff_parser = subparsers.add_parser("sniff", help="Capture and summarize packets")
    sniff_parser.add_argument("--iface", default=None, help="Network interface (example: eth0)")
    sniff_parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = unlimited)")
    sniff_parser.add_argument("--filter", default="", help="Optional BPF filter (example: tcp or udp port 53)")
    sniff_parser.add_argument("--output", default=None, help="Optional path to append packet summaries")

    safe_parser = subparsers.add_parser("security-note", help="Explain why spoofing tools are kept separate")
    safe_parser.add_argument(
        "--topic",
        default="spoofing",
        choices=["spoofing"],
        help="Safety topic to display",
    )

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "discover":
            clients = discover_hosts(args.cidr, args.timeout)
            print_discovery_results(clients)
            return

        if args.command == "portscan":
            open_ports = port_scan(args.target, args.start_port, args.end_port, args.workers, args.timeout)
            print_port_results(open_ports)
            return

        if args.command == "sniff":
            start_sniffer(args.iface, args.count, args.filter, args.output)
            return

        if args.command == "security-note":
            print("Spoofing scripts are intentionally excluded from the unified CLI.")
            print("Use them only in authorized lab environments and keep strict legal boundaries.")
            return
    except PermissionError:
        print("Permission denied. Raw packet operations may require sudo/root privileges.")
        sys.exit(1)
    except ValueError as exc:
        print(f"Error: {exc}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)


if __name__ == "__main__":
    main()