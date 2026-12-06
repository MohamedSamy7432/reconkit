"""reconkit.probe - part of the reconkit package."""
import concurrent.futures as futures
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .http import _headers
from .tech import detect_tech


@dataclass
class Host:
    name: str
    ip: str = ""
    status: int = 0
    scheme: str = ""
    server: str = ""
    title: str = ""
    final_url: str = ""
    error: str = ""
    tech: list = field(default_factory=list)
    ports: list = field(default_factory=list)

    @property
    def alive(self):
        return bool(self.status)

def split_host(name):
    """Split "host:port" into (host, port or None) so a host list can name a port."""
    head, sep, tail = name.partition(":")
    if sep and tail.isdigit() and head and ":" not in tail:
        return head, int(tail)
    return name, None

def resolve(hosts, threads):
    def one(name):
        bare, _ = split_host(name)
        try:
            return name, socket.gethostbyname(bare)
        except Exception:
            return name, ""

    with futures.ThreadPoolExecutor(max_workers=threads) as pool:
        return dict(pool.map(one, hosts))

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

def http_probe(host, ip, timeout):
    """Try HTTPS then HTTP, keep the first answer, and record what it said."""
    if not ip:
        host.error = "does not resolve"
        return host
    context = ssl.create_default_context()
    hostname, port = split_host(host.name)
    netloc = f"{hostname}:{port}" if port else hostname
    for scheme in ("https", "http"):
        url = f"{scheme}://{netloc}/"
        req = urllib.request.Request(url, headers=_headers())
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                body = resp.read(65536).decode("utf-8", "replace")
                host.status = resp.status
                host.scheme = scheme
                host.server = resp.headers.get("Server", "")
                host.final_url = resp.geturl()
                match = TITLE_RE.search(body)
                if match:
                    host.title = " ".join(match.group(1).split())[:70]
                host.tech = detect_tech(
                    resp.headers, resp.headers.get_all("Set-Cookie") or [], body
                )
                return host
        except urllib.error.HTTPError as exc:
            host.status = exc.code
            host.scheme = scheme
            host.server = exc.headers.get("Server", "") if exc.headers else ""
            host.final_url = url
            host.title = ""
            try:
                body = exc.read(65536).decode("utf-8", "replace")
            except Exception:
                body = ""
            if exc.headers:
                host.tech = detect_tech(
                    exc.headers, exc.headers.get_all("Set-Cookie") or [], body
                )
            return host
        except ssl.SSLError as exc:
            host.error = f"tls error ({exc.reason or 'handshake'})"
        except Exception as exc:
            host.error = type(exc).__name__
    return host
