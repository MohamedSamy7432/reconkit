"""reconkit.tech - part of the reconkit package."""
import re

SERVER_TECH = [
    ("nginx", "nginx"), ("apache", "Apache"), ("litespeed", "LiteSpeed"),
    ("microsoft-iis", "IIS"), ("caddy", "Caddy"), ("openresty", "OpenResty"),
    ("gunicorn", "gunicorn"), ("uvicorn", "uvicorn"), ("werkzeug", "Werkzeug"),
    ("kestrel", "Kestrel"), ("vercel", "Vercel"), ("cloudflare", "Cloudflare"),
    ("netlify", "Netlify"), ("github.com", "GitHub Pages"),
    ("amazons3", "Amazon S3"), ("envoy", "Envoy"), ("google frontend", "Google"),
]

POWERED_TECH = [
    ("php", "PHP"), ("express", "Express"), ("asp.net", "ASP.NET"),
    ("next.js", "Next.js"), ("nuxt", "Nuxt"), ("flask", "Flask"),
    ("django", "Django"), ("phusion passenger", "Rails"), ("rails", "Rails"),
    ("servlet", "Java"), ("plone", "Plone"),
]

HEADER_TECH = [
    ("cf-ray:", "Cloudflare"), ("cf-cache-status:", "Cloudflare"),
    ("x-vercel-", "Vercel"), ("x-nextjs-", "Next.js"),
    ("x-nf-", "Netlify"), ("x-netlify-", "Netlify"),
    ("x-served-by:", "Fastly"), ("x-fastly-", "Fastly"),
    ("x-akamai-", "Akamai"), ("akamai-grn:", "Akamai"),
    ("x-amz-cf-", "AWS CloudFront"), ("x-amzn-", "AWS"),
    ("x-azure-", "Azure"), ("x-msedge-", "Azure"),
    ("x-github-request-id:", "GitHub"),
    ("x-drupal-cache:", "Drupal"), ("x-shopify-", "Shopify"),
]

COOKIE_TECH = [
    ("phpsessid", "PHP"), ("jsessionid", "Java"),
    ("asp.net_sessionid", "ASP.NET"), (".aspxauth", "ASP.NET"),
    ("laravel_session", "Laravel"), ("xsrf-token", "Laravel"),
    ("csrftoken", "Django"), ("connect.sid", "Express"),
    ("_rails", "Rails"), ("_session_id", "Rails"),
    ("wordpress_", "WordPress"), ("wp-settings", "WordPress"),
    ("_shopify", "Shopify"), ("__cf", "Cloudflare"),
    ("cf_clearance", "Cloudflare"), ("_ga", "Google Analytics"),
]

BODY_TECH = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"drupal-settings-json|sites/default/files", "Drupal"),
    (r"content=\"joomla|/media/jui/", "Joomla"),
    (r"__next_data__|/_next/static", "Next.js"),
    (r"__nuxt__|/_nuxt/", "Nuxt"),
    (r"data-reactroot|react-dom|__react", "React"),
    (r"data-v-[0-9a-f]{8}|__vue__", "Vue.js"),
    (r"ng-version=|ng-app=", "Angular"),
    (r"svelte-[0-9a-z]{6}", "Svelte"),
    (r"jquery(\.min)?\.js", "jQuery"),
    (r"bootstrap(\.min)?\.(css|js)", "Bootstrap"),
    (r"tailwind(css)?(\.min)?\.(css|js)", "Tailwind CSS"),
    (r"googletagmanager\.com|gtag\(", "Google Analytics"),
    (r"fonts\.googleapis\.com", "Google Fonts"),
    (r"cdn\.shopify\.com", "Shopify"),
    (r"static\.wixstatic\.com", "Wix"),
    (r"static1\.squarespace\.com", "Squarespace"),
    (r"google\.com/recaptcha", "reCAPTCHA"),
    (r"cloudflareinsights\.com|/cdn-cgi/", "Cloudflare"),
]

def detect_tech(headers, cookies, body):
    """Return an ordered, de-duplicated list of stack markers for one response."""
    server = (headers.get("Server") or "").lower()
    powered = (headers.get("X-Powered-By") or "").lower()
    header_blob = "\n".join(f"{k.lower()}: {v}".lower() for k, v in headers.items())
    cookie_blob = "\n".join(str(c).split("=")[0].strip().lower() for c in cookies)
    body_blob = (body or "").lower()[:60000]
    found = []

    def add(label):
        if label not in found:
            found.append(label)

    for needle, label in SERVER_TECH:
        if needle in server:
            add(label)
    for needle, label in POWERED_TECH:
        if needle in powered:
            add(label)
    for needle, label in HEADER_TECH:
        if needle in header_blob:
            add(label)
    for prefix, label in COOKIE_TECH:
        if any(name.startswith(prefix) for name in cookie_blob.splitlines() if name):
            add(label)
    for pattern, label in BODY_TECH:
        if body_blob and re.search(pattern, body_blob, re.I):
            add(label)
    return found
