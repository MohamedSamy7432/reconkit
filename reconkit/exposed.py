"""reconkit.exposed - part of the reconkit package."""
import re
import urllib.error
import urllib.request

from .http import _headers

EXPOSED_PATHS = [
    (".git/HEAD", "git"), (".git/config", "git"), (".env", "env"), (".env.local", "env"),
    (".env.production", "env"), ("config.php", "php"), ("config.php.bak", "php"),
    ("wp-config.php", "php"), ("wp-config.php.bak", "php"), ("backup.zip", "zip"),
    ("backup.tar.gz", "gzip"), ("backup.sql", "sql"), ("db.sql", "sql"), ("dump.sql", "sql"),
    (".DS_Store", "dsstore"), (".htpasswd", "htpasswd"), (".svn/entries", "svn"),
    ("web.config", "config"), ("package.json", "json"), ("composer.lock", "json"),
    ("id_rsa", "key"), ("docker-compose.yml", "yaml"), ("phpinfo.php", "phpinfo"),
    ("server-status", "apache"), (".aws/credentials", "aws"),
    ("storage/logs/laravel.log", "log"), (".idea/workspace.xml", "xml"), (".npmrc", "env"),
]

def _check_exposed(kind, body):
    """Does the body actually look like the file we asked for?"""
    text = body.decode("utf-8", "replace")
    if kind == "git":
        return "ref:" in text or "[core]" in text
    if kind == "env":
        return bool(re.search(r"^[A-Za-z_][A-Za-z0-9_]*=", text, re.M))
    if kind == "php":
        return "<?php" in text
    if kind == "zip":
        return body[:2] == b"PK"
    if kind == "gzip":
        return body[:2] == b"\x1f\x8b"
    if kind == "sql":
        return "create table" in text.lower() or "insert into" in text.lower()
    if kind == "dsstore":
        return body[:4] == b"\x00\x00\x00\x01"
    if kind == "htpasswd":
        return bool(re.search(r"^[^:\s]+:\$", text, re.M))
    if kind == "svn":
        return "svn" in text.lower() or text.strip().startswith("dir")
    if kind == "config":
        return "<configuration" in text or text.strip().startswith("<?xml")
    if kind == "json":
        return text.strip().startswith("{")
    if kind == "key":
        return "PRIVATE KEY" in text
    if kind == "yaml":
        return "services:" in text or "version:" in text
    if kind == "phpinfo":
        return "php version" in text.lower() or "phpinfo()" in text
    if kind == "apache":
        return "server status" in text.lower() or "requests currently being processed" in text.lower()
    if kind == "aws":
        return "[default]" in text or "aws_access_key_id" in text
    if kind == "log":
        return bool(re.search(r"\.(ERROR|WARNING|INFO)", text))
    if kind == "xml":
        return text.strip().startswith("<?xml")
    return bool(text.strip())

def exposed_scan(hosts, timeout, quiet=False):
    """Request the well-known sensitive paths and keep only real content.

    A 200 alone is not enough: the body has to look like the file that was
    asked for, otherwise it is reported as a note, never as a finding.
    """
    found, notes = [], []
    for host in hosts:
        if not host.alive:
            continue
        base = f"{host.scheme or 'https'}://{host.name}"
        for path, kind in EXPOSED_PATHS:
            req = urllib.request.Request(f"{base}/{path}", headers=_headers())
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = resp.read(4096)
                    status = resp.status
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    notes.append("stopped on HTTP 429")
                    return found, "; ".join(dict.fromkeys(notes))
                continue
            except Exception:
                continue
            if status != 200 or not body:
                continue
            if not _check_exposed(kind, body):
                notes.append(f"{host.name}/{path}: 200 but the content is not a {kind} file")
                continue
            found.append({"host": host.name, "path": "/" + path, "status": status,
                          "size": len(body), "check": kind})
    return found, "; ".join(dict.fromkeys(notes))
