"""reconkit.takeover - spot subdomains whose CNAME points at an unclaimed service.

A CNAME alone proves nothing: plenty of live sites sit behind GitHub Pages or
Heroku. A takeover is only reported when the host answers with the service's
own "this resource does not exist" page as well.
"""
import socket
import urllib.error
import urllib.request

from .http import _headers

# service: (CNAME suffixes, the body text the service serves for a resource nobody claimed)
FINGERPRINTS = [
    ("GitHub Pages", ("github.io",), ["there isn't a github pages site here"]),
    ("Heroku", ("herokuapp.com", "herokussl.com", "herokudns.com"), ["no such app"]),
    ("Amazon S3", ("s3.amazonaws.com", "s3-website"), ["nosuchbucket", "the specified bucket does not exist"]),
    ("Azure", ("azurewebsites.net", "cloudapp.azure.com", "azureedge.net", "trafficmanager.net"),
     ["error 404 - web app not found"]),
    ("Shopify", ("myshopify.com",), ["sorry, this shop is currently unavailable"]),
    ("Netlify", ("netlify.app", "netlify.com"), ["not found - request id"]),
    ("Vercel", ("vercel.app", "now.sh"), ["the deployment could not be found"]),
    ("Fastly", ("fastly.net", "fastlylb.net"), ["fastly error: unknown domain"]),
    ("WordPress", ("wordpress.com",), ["do you want to register"]),
    ("Tumblr", ("tumblr.com",), ["there's nothing here", "whatever you were looking for"]),
    ("Pantheon", ("pantheonsite.io",), ["the gods are wise"]),
    ("Zendesk", ("zendesk.com",), ["help center closed"]),
    ("Unbounce", ("unbouncepages.com",), ["the requested url was not found on this server"]),
    ("Surge", ("surge.sh",), ["project not found"]),
    ("Bitbucket", ("bitbucket.io",), ["repository not found"]),
    ("Read the Docs", ("readthedocs.io",), ["unknown domain"]),
]

BODY_LIMIT = 20000


def cname_of(name):
    """The canonical name this host points at, or "" when the system will not say."""
    try:
        info = socket.getaddrinfo(name, None, flags=socket.AI_CANONNAME)
    except Exception:
        return ""
    for row in info:
        canon = row[3] if len(row) > 3 else ""
        if canon:
            canon = canon.rstrip(".").lower()
            if canon != name.lower():
                return canon
    return ""


def match_service(cname):
    """The service a CNAME belongs to, or None."""
    text = (cname or "").lower().rstrip(".")
    for service, suffixes, _signatures in FINGERPRINTS:
        for suffix in suffixes:
            if text == suffix or text.endswith("." + suffix) or suffix in text:
                return service
    return None


def match_body(service, body):
    """The signature that says the service resource is unclaimed, or ""."""
    text = (body or "").lower()
    for name, _suffixes, signatures in FINGERPRINTS:
        if name != service:
            continue
        for signature in signatures:
            if signature in text:
                return signature
    return ""


def _body(host, timeout):
    """The first bytes the host serves, over whichever scheme answers."""
    scheme = host.scheme or "https"
    url = f"{scheme}://{host.name}/"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=_headers()),
                                    timeout=timeout) as resp:
            return resp.read(BODY_LIMIT).decode("utf-8", "replace"), resp.status
    except urllib.error.HTTPError as exc:
        try:
            return exc.read(BODY_LIMIT).decode("utf-8", "replace"), exc.code
        except Exception:
            return "", exc.code
    except Exception:
        return "", 0


def check_takeover(hosts, timeout):
    """Report a takeover only when the CNAME and the page both point at it."""
    found, notes = [], []
    for host in hosts:
        if not host.alive:
            continue
        cname = cname_of(host.name)
        if not cname:
            continue
        service = match_service(cname)
        if not service:
            continue
        body, status = _body(host, timeout)
        signature = match_body(service, body)
        if not signature:
            notes.append(f"{host.name} -> {cname} ({service}) but the page is not an unclaimed one")
            continue
        found.append({"host": host.name, "cname": cname, "service": service,
                      "signature": signature, "status": status})
    return found, "; ".join(dict.fromkeys(notes))
