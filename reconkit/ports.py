"""reconkit.ports - part of the reconkit package."""
import concurrent.futures as futures
import socket


def scan_ports(ip, ports, timeout, threads):
    open_ports = []

    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except Exception:
            return None

    with futures.ThreadPoolExecutor(max_workers=min(threads, max(1, len(ports)))) as pool:
        for port in pool.map(check, ports):
            if port:
                open_ports.append(port)
    return sorted(open_ports)
