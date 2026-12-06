#!/usr/bin/env python3
"""reconkit - small passive/active recon helper for a single domain.

Pipeline: enumerate subdomains -> resolve -> probe HTTP(S) -> fingerprint the stack
-> scan a few TCP ports -> optionally brute-force common paths -> optionally run
nuclei, then print one summary (and optionally write JSON).

Standard library only. Use it only on domains you own or are authorised to test.
"""

import argparse
import concurrent.futures as futures
import hashlib
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict

USER_AGENT = "reconkit/1.4 (+authorised security testing)"
VERSION = "1.5"
DEFAULT_PORTS = "80,443"
DIR_WORDLIST = """
.DS_Store
.env
.env.backup
.env.local
.env.production
.git
.git/HEAD
.git/config
.gitignore
.htaccess
.htpasswd
.svn
.well-known
.well-known/openid-configuration
.well-known/security.txt
CHANGELOG.md
Dockerfile
Gemfile
LICENSE
Makefile
README.md
account
account.asp
account.aspx
account.bak
account.env
account.html
account.json
account.jsp
account.old
account.php
account.sql
account.tar.gz
account.txt
account.xml
account.zip
accounts
actuator
actuator/env
actuator/health
actuator/metrics
admin
admin.1
admin.asp
admin.aspx
admin.bak
admin.copy
admin.env
admin.html
admin.json
admin.jsp
admin.old
admin.orig
admin.php
admin.save
admin.sql
admin.swp
admin.tar.gz
admin.txt
admin.xml
admin.zip
admin/1
admin/admin
admin/backup
admin/config
admin/config.php
admin/dashboard
admin/data
admin/db
admin/dev
admin/download
admin/export
admin/import
admin/index
admin/index.html
admin/index.php
admin/list
admin/login
admin/logs
admin/old
admin/readme.txt
admin/robots.txt
admin/settings
admin/test
admin/tmp
admin/upload
admin/users
admin1
adminarea
administrator
adminpanel
admin~
ajax
alerts
analytics
api
api-docs
api.asp
api.aspx
api.bak
api.env
api.html
api.json
api.jsp
api.old
api.php
api.sql
api.tar.gz
api.txt
api.xml
api.zip
api/1
api/admin
api/backup
api/config
api/config.php
api/data
api/db
api/dev
api/docs
api/download
api/export
api/health
api/import
api/index
api/index.html
api/index.php
api/list
api/login
api/logs
api/old
api/readme.txt
api/robots.txt
api/settings
api/status
api/swagger
api/test
api/tmp
api/upload
api/users
api/v1
api/v1/docs
api/v1/health
api/v1/status
api/v1/users
api/v2
api/v2/users
api/v3
apis
app
app/1
app/admin
app/backup
app/config
app/config.php
app/data
app/db
app/dev
app/download
app/export
app/import
app/index
app/index.html
app/index.php
app/list
app/login
app/logs
app/old
app/readme.txt
app/robots.txt
app/settings
app/test
app/tmp
app/upload
app/users
apple-touch-icon.png
apps
archive
archives
assets
assets/1
assets/admin
assets/backup
assets/config
assets/config.php
assets/css
assets/data
assets/db
assets/dev
assets/download
assets/export
assets/import
assets/index
assets/index.html
assets/index.php
assets/js
assets/list
assets/login
assets/logs
assets/old
assets/readme.txt
assets/robots.txt
assets/settings
assets/test
assets/tmp
assets/upload
assets/users
auth
auth.asp
auth.aspx
auth.bak
auth.env
auth.html
auth.json
auth.jsp
auth.old
auth.php
auth.sql
auth.tar.gz
auth.txt
auth.xml
auth.zip
auth/1
auth/admin
auth/backup
auth/config
auth/config.php
auth/data
auth/db
auth/dev
auth/download
auth/export
auth/import
auth/index
auth/index.html
auth/index.php
auth/list
auth/login
auth/logout
auth/logs
auth/old
auth/readme.txt
auth/robots.txt
auth/settings
auth/test
auth/tmp
auth/token
auth/upload
auth/users
backup
backup.asp
backup.aspx
backup.bak
backup.env
backup.html
backup.json
backup.jsp
backup.old
backup.php
backup.sql
backup.tar.gz
backup.txt
backup.xml
backup.zip
backup/1
backup/2023
backup/2023.zip
backup/2024
backup/2024.zip
backup/2025
backup/2025.zip
backup/2026
backup/2026.zip
backup/admin
backup/backup
backup/config
backup/config.php
backup/data
backup/db
backup/dev
backup/download
backup/export
backup/import
backup/index
backup/index.html
backup/index.php
backup/list
backup/login
backup/logs
backup/old
backup/readme.txt
backup/robots.txt
backup/settings
backup/test
backup/tmp
backup/upload
backup/users
backups
backups/1
backups/2023
backups/2023.zip
backups/2024
backups/2024.zip
backups/2025
backups/2025.zip
backups/2026
backups/2026.zip
backups/admin
backups/backup
backups/config
backups/config.php
backups/data
backups/db
backups/dev
backups/download
backups/export
backups/import
backups/index
backups/index.html
backups/index.php
backups/list
backups/login
backups/logs
backups/old
backups/readme.txt
backups/robots.txt
backups/settings
backups/test
backups/tmp
backups/upload
backups/users
blog
build
builds
cache
cache.asp
cache.aspx
cache.bak
cache.env
cache.html
cache.json
cache.jsp
cache.old
cache.php
cache.sql
cache.tar.gz
cache.txt
cache.xml
cache.zip
cgi-bin
cli
clientaccesspolicy.xml
composer.json
composer.lock
config
config.1
config.asp
config.aspx
config.bak
config.copy
config.env
config.html
config.json
config.jsp
config.old
config.orig
config.php
config.php.bak
config.save
config.sql
config.swp
config.tar.gz
config.txt
config.xml
config.zip
config/1
config/admin
config/backup
config/config
config/config.php
config/data
config/db
config/dev
config/download
config/export
config/import
config/index
config/index.html
config/index.php
config/list
config/login
config/logs
config/old
config/readme.txt
config/robots.txt
config/settings
config/test
config/tmp
config/upload
config/users
configs
config~
console
console.asp
console.aspx
console.bak
console.env
console.html
console.json
console.jsp
console.old
console.php
console.sql
console.tar.gz
console.txt
console.xml
console.zip
console/login
cpanel
cron
crossdomain.xml
css
css.asp
css.aspx
css.bak
css.env
css.html
css.json
css.jsp
css.old
css.php
css.sql
css.tar.gz
css.txt
css.xml
css.zip
css/1
css/admin
css/backup
css/config
css/config.php
css/data
css/db
css/dev
css/download
css/export
css/import
css/index
css/index.html
css/index.php
css/list
css/login
css/logs
css/old
css/readme.txt
css/robots.txt
css/settings
css/test
css/tmp
css/upload
css/users
dashboard
dashboard.asp
dashboard.aspx
dashboard.bak
dashboard.env
dashboard.html
dashboard.json
dashboard.jsp
dashboard.old
dashboard.php
dashboard.sql
dashboard.tar.gz
dashboard.txt
dashboard.xml
dashboard.zip
dashboard/1
dashboard/admin
dashboard/backup
dashboard/config
dashboard/config.php
dashboard/data
dashboard/db
dashboard/dev
dashboard/download
dashboard/export
dashboard/import
dashboard/index
dashboard/index.html
dashboard/index.php
dashboard/list
dashboard/login
dashboard/logs
dashboard/old
dashboard/readme.txt
dashboard/robots.txt
dashboard/settings
dashboard/test
dashboard/tmp
dashboard/upload
dashboard/users
data
data.asp
data.aspx
data.bak
data.env
data.html
data.json
data.jsp
data.old
data.php
data.sql
data.tar.gz
data.txt
data.xml
data.zip
data/1
data/2023
data/2023.zip
data/2024
data/2024.zip
data/2025
data/2025.zip
data/2026
data/2026.zip
data/admin
data/backup
data/config
data/config.php
data/data
data/db
data/dev
data/download
data/export
data/import
data/index
data/index.html
data/index.php
data/list
data/login
data/logs
data/old
data/readme.txt
data/robots.txt
data/settings
data/test
data/tmp
data/upload
data/users
database.sql
db
db.1
db.asp
db.aspx
db.bak
db.copy
db.env
db.html
db.json
db.jsp
db.old
db.orig
db.php
db.save
db.sql
db.swp
db.tar.gz
db.txt
db.xml
db.zip
db/1
db/2023
db/2023.zip
db/2024
db/2024.zip
db/2025
db/2025.zip
db/2026
db/2026.zip
db/admin
db/backup
db/config
db/config.php
db/data
db/db
db/dev
db/download
db/export
db/import
db/index
db/index.html
db/index.php
db/list
db/login
db/logs
db/old
db/readme.txt
db/robots.txt
db/settings
db/test
db/tmp
db/upload
db/users
db~
debug
debug/vars
default.aspx
demo
dev
dev/1
dev/admin
dev/backup
dev/config
dev/config.php
dev/data
dev/db
dev/dev
dev/download
dev/export
dev/import
dev/index
dev/index.html
dev/index.php
dev/list
dev/login
dev/logs
dev/old
dev/readme.txt
dev/robots.txt
dev/settings
dev/test
dev/tmp
dev/upload
dev/users
dist
docker
docker-compose.yml
docs
docs.asp
docs.aspx
docs.bak
docs.env
docs.html
docs.json
docs.jsp
docs.old
docs.php
docs.sql
docs.tar.gz
docs.txt
docs.xml
docs.zip
docs/1
docs/admin
docs/backup
docs/config
docs/config.php
docs/data
docs/db
docs/dev
docs/download
docs/export
docs/import
docs/index
docs/index.html
docs/index.php
docs/list
docs/login
docs/logs
docs/old
docs/readme.txt
docs/robots.txt
docs/settings
docs/test
docs/tmp
docs/upload
docs/users
download
downloads
dump.sql
editor
email
env
error
export
export.asp
export.aspx
export.bak
export.env
export.html
export.json
export.jsp
export.old
export.php
export.sql
export.tar.gz
export.txt
export.xml
export.zip
export/2023
export/2023.zip
export/2024
export/2024.zip
export/2025
export/2025.zip
export/2026
export/2026.zip
exports
favicon.ico
files
files.asp
files.aspx
files.bak
files.env
files.html
files.json
files.jsp
files.old
files.php
files.sql
files.tar.gz
files.txt
files.xml
files.zip
files/1
files/admin
files/backup
files/config
files/config.php
files/data
files/db
files/dev
files/download
files/export
files/import
files/index
files/index.html
files/index.php
files/list
files/login
files/logs
files/old
files/readme.txt
files/robots.txt
files/settings
files/test
files/tmp
files/upload
files/users
fonts
forum
graphql
health
healthz
help
home
home.asp
home.aspx
home.bak
home.env
home.html
home.json
home.jsp
home.old
home.php
home.sql
home.tar.gz
home.txt
home.xml
home.zip
humans.txt
id_rsa
id_rsa.pub
images
images.asp
images.aspx
images.bak
images.env
images.html
images.json
images.jsp
images.old
images.php
images.sql
images.tar.gz
images.txt
images.xml
images.zip
images/1
images/admin
images/backup
images/config
images/config.php
images/data
images/db
images/dev
images/download
images/export
images/import
images/index
images/index.html
images/index.php
images/list
images/login
images/logs
images/old
images/readme.txt
images/robots.txt
images/settings
images/test
images/tmp
images/upload
images/users
img
import.asp
import.aspx
import.bak
import.env
import.html
import.json
import.jsp
import.old
import.php
import.sql
import.tar.gz
import.txt
import.xml
import.zip
includes
index
index.1
index.asp
index.aspx
index.bak
index.copy
index.env
index.html
index.json
index.jsp
index.old
index.orig
index.php
index.save
index.sql
index.swp
index.tar.gz
index.txt
index.xml
index.zip
index~
info
info.asp
info.aspx
info.bak
info.env
info.html
info.json
info.jsp
info.old
info.php
info.sql
info.tar.gz
info.txt
info.xml
info.zip
install
install.asp
install.aspx
install.bak
install.env
install.html
install.json
install.jsp
install.old
install.php
install.sql
install.tar.gz
install.txt
install.xml
install.zip
internal
internal/1
internal/admin
internal/backup
internal/config
internal/config.php
internal/data
internal/db
internal/debug
internal/dev
internal/download
internal/export
internal/import
internal/index
internal/index.html
internal/index.php
internal/list
internal/login
internal/logs
internal/old
internal/readme.txt
internal/robots.txt
internal/settings
internal/status
internal/test
internal/tmp
internal/upload
internal/users
intranet
js
js.asp
js.aspx
js.bak
js.env
js.html
js.json
js.jsp
js.old
js.php
js.sql
js.tar.gz
js.txt
js.xml
js.zip
js/1
js/admin
js/backup
js/config
js/config.php
js/data
js/db
js/dev
js/download
js/export
js/import
js/index
js/index.html
js/index.php
js/list
js/login
js/logs
js/old
js/readme.txt
js/robots.txt
js/settings
js/test
js/tmp
js/upload
js/users
json
keys
lib
libs
liveness
log
login
login.1
login.asp
login.aspx
login.bak
login.copy
login.env
login.html
login.json
login.jsp
login.old
login.orig
login.php
login.save
login.sql
login.swp
login.tar.gz
login.txt
login.xml
login.zip
login~
logout
logout.asp
logout.aspx
logout.bak
logout.env
logout.html
logout.json
logout.jsp
logout.old
logout.php
logout.sql
logout.tar.gz
logout.txt
logout.xml
logout.zip
logs
logs/1
logs/admin
logs/backup
logs/config
logs/config.php
logs/data
logs/db
logs/dev
logs/download
logs/export
logs/import
logs/index
logs/index.html
logs/index.php
logs/list
logs/login
logs/logs
logs/old
logs/readme.txt
logs/robots.txt
logs/settings
logs/test
logs/tmp
logs/upload
logs/users
mail
mail.asp
mail.aspx
mail.bak
mail.env
mail.html
mail.json
mail.jsp
mail.old
mail.php
mail.sql
mail.tar.gz
mail.txt
mail.xml
mail.zip
manage
manage/login
manager
manifest.json
media
media/1
media/admin
media/backup
media/config
media/config.php
media/data
media/db
media/dev
media/download
media/export
media/import
media/index
media/index.html
media/index.php
media/list
media/login
media/logs
media/old
media/readme.txt
media/robots.txt
media/settings
media/test
media/tmp
media/upload
media/users
member
members
metrics
mobile
monitor
mysql
new
node_modules
oauth
oauth2
old
old/1
old/2023
old/2023.zip
old/2024
old/2024.zip
old/2025
old/2025.zip
old/2026
old/2026.zip
old/admin
old/backup
old/config
old/config.php
old/data
old/db
old/dev
old/download
old/export
old/import
old/index
old/index.html
old/index.php
old/list
old/login
old/logs
old/old
old/readme.txt
old/robots.txt
old/settings
old/test
old/tmp
old/upload
old/users
openapi.json
package-lock.json
package.json
panel
panel.asp
panel.aspx
panel.bak
panel.env
panel.html
panel.json
panel.jsp
panel.old
panel.php
panel.sql
panel.tar.gz
panel.txt
panel.xml
panel.zip
panel/1
panel/admin
panel/backup
panel/config
panel/config.php
panel/data
panel/db
panel/dev
panel/download
panel/export
panel/import
panel/index
panel/index.html
panel/index.php
panel/list
panel/login
panel/logs
panel/old
panel/readme.txt
panel/robots.txt
panel/settings
panel/test
panel/tmp
panel/upload
panel/users
password
phpinfo
phpinfo.php
portal
portal.asp
portal.aspx
portal.bak
portal.env
portal.html
portal.json
portal.jsp
portal.old
portal.php
portal.sql
portal.tar.gz
portal.txt
portal.xml
portal.zip
portal/1
portal/admin
portal/backup
portal/config
portal/config.php
portal/data
portal/db
portal/dev
portal/download
portal/export
portal/import
portal/index
portal/index.html
portal/index.php
portal/list
portal/login
portal/logs
portal/old
portal/readme.txt
portal/robots.txt
portal/settings
portal/test
portal/tmp
portal/upload
portal/users
private
profile
profile.asp
profile.aspx
profile.bak
profile.env
profile.html
profile.json
profile.jsp
profile.old
profile.php
profile.sql
profile.tar.gz
profile.txt
profile.xml
profile.zip
prometheus
public
readiness
register
register.asp
register.aspx
register.bak
register.env
register.html
register.json
register.jsp
register.old
register.php
register.sql
register.tar.gz
register.txt
register.xml
register.zip
requirements.txt
reset
robots.asp
robots.aspx
robots.bak
robots.env
robots.html
robots.json
robots.jsp
robots.old
robots.php
robots.sql
robots.tar.gz
robots.txt
robots.xml
robots.zip
root
rss
sass
search
search.asp
search.aspx
search.bak
search.env
search.html
search.json
search.jsp
search.old
search.php
search.sql
search.tar.gz
search.txt
search.xml
search.zip
secret
secrets
secure
secure/login
server-info
server-status
server/status
service-worker.js
setup
setup.asp
setup.aspx
setup.bak
setup.env
setup.html
setup.json
setup.jsp
setup.old
setup.php
setup.sql
setup.tar.gz
setup.txt
setup.xml
setup.zip
shell.php
signin
signup
site.zip
sitemap.asp
sitemap.aspx
sitemap.bak
sitemap.env
sitemap.html
sitemap.json
sitemap.jsp
sitemap.old
sitemap.php
sitemap.sql
sitemap.tar.gz
sitemap.txt
sitemap.xml
sitemap.zip
source.zip
src
src.zip
ssh
staging
staging/1
staging/admin
staging/backup
staging/config
staging/config.php
staging/data
staging/db
staging/dev
staging/download
staging/export
staging/import
staging/index
staging/index.html
staging/index.php
staging/list
staging/login
staging/logs
staging/old
staging/readme.txt
staging/robots.txt
staging/settings
staging/test
staging/tmp
staging/upload
staging/users
static
static/1
static/admin
static/backup
static/config
static/config.php
static/data
static/db
static/dev
static/download
static/export
static/import
static/index
static/index.html
static/index.php
static/list
static/login
static/logs
static/old
static/readme.txt
static/robots.txt
static/settings
static/test
static/tmp
static/upload
static/users
stats
status
status.asp
status.aspx
status.bak
status.env
status.html
status.json
status.jsp
status.old
status.php
status.sql
status.tar.gz
status.txt
status.xml
status.zip
storage
support
swagger
swagger.json
system
system/1
system/admin
system/backup
system/config
system/config.php
system/data
system/db
system/dev
system/download
system/export
system/import
system/index
system/index.html
system/index.php
system/list
system/login
system/logs
system/old
system/readme.txt
system/robots.txt
system/settings
system/test
system/tmp
system/upload
system/users
temp
temp.asp
temp.aspx
temp.bak
temp.env
temp.html
temp.json
temp.jsp
temp.old
temp.php
temp.sql
temp.tar.gz
temp.txt
temp.xml
temp.zip
test
test.asp
test.aspx
test.bak
test.env
test.html
test.json
test.jsp
test.old
test.php
test.sql
test.tar.gz
test.txt
test.xml
test.zip
test/1
test/admin
test/backup
test/config
test/config.php
test/data
test/db
test/dev
test/download
test/export
test/import
test/index
test/index.html
test/index.php
test/list
test/login
test/logs
test/old
test/readme.txt
test/robots.txt
test/settings
test/test
test/tmp
test/upload
test/users
tests
tmp
tmp/2023
tmp/2023.zip
tmp/2024
tmp/2024.zip
tmp/2025
tmp/2025.zip
tmp/2026
tmp/2026.zip
token
tokens
tools
upload
upload.asp
upload.aspx
upload.bak
upload.env
upload.html
upload.json
upload.jsp
upload.old
upload.php
upload.sql
upload.tar.gz
upload.txt
upload.xml
upload.zip
uploads
uploads/1
uploads/admin
uploads/backup
uploads/config
uploads/config.php
uploads/data
uploads/db
uploads/dev
uploads/download
uploads/export
uploads/files
uploads/import
uploads/index
uploads/index.html
uploads/index.php
uploads/list
uploads/login
uploads/logs
uploads/old
uploads/readme.txt
uploads/robots.txt
uploads/settings
uploads/test
uploads/tmp
uploads/upload
uploads/users
user
user.asp
user.aspx
user.bak
user.env
user.html
user.json
user.jsp
user.old
user.php
user.sql
user.tar.gz
user.txt
user.xml
user.zip
user/1
user/admin
user/backup
user/config
user/config.php
user/data
user/db
user/dev
user/download
user/export
user/import
user/index
user/index.html
user/index.php
user/list
user/login
user/logs
user/old
user/readme.txt
user/robots.txt
user/settings
user/test
user/tmp
user/upload
user/users
users
users.asp
users.aspx
users.bak
users.env
users.html
users.json
users.jsp
users.old
users.php
users.sql
users.tar.gz
users.txt
users.xml
users.zip
users/1
users/admin
users/backup
users/config
users/config.php
users/data
users/db
users/dev
users/download
users/export
users/import
users/index
users/index.html
users/index.php
users/list
users/login
users/logs
users/old
users/readme.txt
users/robots.txt
users/settings
users/test
users/tmp
users/upload
users/users
v1
v2
v2/api-docs
var
vendor
web
web.config
webhook
webhooks
welcome
wp-admin
wp-config.php
wp-config.php.bak
wp-content
wp-includes
www
www.zip
xmlrpc.php
yarn.lock
""".split()

COMMON_WORDLIST = [
    "www", "api", "app", "dev", "staging", "stage", "test", "admin", "portal",
    "mail", "vpn", "git", "ci", "cdn", "static", "docs", "blog", "shop",
    "dashboard", "internal", "intranet", "beta", "demo", "m", "sso",
]


# --------------------------------------------------------------------------- #
# data model
# --------------------------------------------------------------------------- #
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


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def log(step, message, quiet=False):
    if not quiet:
        print(f"[{step}] {message}", flush=True)


def fetch_json(url, timeout, retries=2):
    """GET a JSON document, returning None on any failure."""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=_headers())
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    return None


def normalise(name, domain):
    name = name.strip().lower().strip(".")
    if name.startswith("*."):
        name = name[2:]
    if name.endswith("." + domain) or name == domain:
        return name
    return None


# --------------------------------------------------------------------------- #
# 1. subdomain enumeration
# --------------------------------------------------------------------------- #
def from_crtsh(domain, timeout):
    # crt.sh is often slow; give it more room than the other requests.
    data = fetch_json(f"https://crt.sh/?q=%25.{domain}&output=json", max(timeout, 30))
    if not isinstance(data, list):
        return set(), "unavailable"
    names = set()
    for row in data:
        for value in str(row.get("name_value", "")).splitlines():
            clean = normalise(value, domain)
            if clean:
                names.add(clean)
    return names, f"{len(names)} names"


def from_hackertarget(domain, timeout):
    """Optional third-party passive DNS feed (free tier, rate limited)."""
    try:
        req = urllib.request.Request(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            headers=_headers(),
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
    except Exception:
        return set(), "unavailable"
    if "error" in text.lower() or "," not in text:
        return set(), "unavailable"
    names = set()
    for line in text.splitlines():
        clean = normalise(line.split(",")[0], domain)
        if clean:
            names.add(clean)
    return names, f"{len(names)} names"


def from_subfinder(domain, timeout):
    """Use the subfinder binary when it is installed."""
    import shutil
    import subprocess

    if not shutil.which("subfinder"):
        return set(), "not installed"
    try:
        out = subprocess.run(
            ["subfinder", "-d", domain, "-silent"],
            capture_output=True, text=True, timeout=max(timeout, 120), check=False,
        )
    except Exception:
        return set(), "failed"
    names = {n for n in (normalise(x, domain) for x in out.stdout.split()) if n}
    return names, f"{len(names)} names"


def wildcard_ip(domain, timeout):
    """Return the address a random, non-existent label resolves to, if any."""
    label = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
    try:
        return socket.gethostbyname(f"{label}.{domain}")
    except socket.gaierror:
        return None
    except Exception:
        return None


def from_bruteforce(domain, wordlist, timeout):
    """Resolve a short built-in wordlist. Skipped when wildcard DNS is on."""
    found = set()

    def check(word):
        name = f"{word}.{domain}"
        try:
            socket.gethostbyname(name)
            return name
        except Exception:
            return None

    with futures.ThreadPoolExecutor(max_workers=20) as pool:
        for result in pool.map(check, wordlist):
            if result:
                found.add(result)
    return found, f"{len(found)} names"


def enumerate_subdomains(domain, sources, timeout, quiet, total_steps=4):
    names = {domain}
    if "crt" in sources:
        found, note = from_crtsh(domain, timeout)
        names |= found
        log(f"1/{total_steps}", f"crt.sh ....... {note}", quiet)
    if "hackertarget" in sources:
        found, note = from_hackertarget(domain, timeout)
        names |= found
        log(f"1/{total_steps}", f"hackertarget . {note}", quiet)
    if "subfinder" in sources:
        found, note = from_subfinder(domain, timeout)
        names |= found
        log(f"1/{total_steps}", f"subfinder .... {note}", quiet)
    if "brute" in sources:
        wildcard = wildcard_ip(domain, timeout)
        if wildcard:
            log(f"1/{total_steps}", f"wildcard DNS . yes (*.{domain} -> {wildcard}), brute skipped", quiet)
        else:
            found, note = from_bruteforce(domain, COMMON_WORDLIST, timeout)
            names |= found
            log(f"1/{total_steps}", f"brute ........ {note}", quiet)
    return sorted(names)


# --------------------------------------------------------------------------- #
# technology fingerprinting
# --------------------------------------------------------------------------- #
# These are heuristics read from what the server already sends back: the Server
# header, X-Powered-By, other response headers, Set-Cookie names and the first
# part of the page body. No extra requests, no guessing beyond the markers below.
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


# --------------------------------------------------------------------------- #
# 2. resolution
# --------------------------------------------------------------------------- #
def resolve(hosts, threads):
    def one(name):
        try:
            return name, socket.gethostbyname(name)
        except Exception:
            return name, ""

    with futures.ThreadPoolExecutor(max_workers=threads) as pool:
        return dict(pool.map(one, hosts))


# --------------------------------------------------------------------------- #
# 3. http probe
# --------------------------------------------------------------------------- #
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def http_probe(host, ip, timeout):
    """Try HTTPS then HTTP, keep the first answer, and record what it said."""
    if not ip:
        host.error = "does not resolve"
        return host
    context = ssl.create_default_context()
    for scheme in ("https", "http"):
        url = f"{scheme}://{host.name}/"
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


# --------------------------------------------------------------------------- #
# 4. port scan
# --------------------------------------------------------------------------- #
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


# --------------------------------------------------------------------------- #
# 5. path brute-force (optional)
# --------------------------------------------------------------------------- #
DIR_NOISE = {404, 410}          # a path answering one of these is treated as missing
DIR_MAX_WORKERS = 10            # cap, whatever --threads says
DIR_MAX_ERRORS = 15             # stop after this many network errors in a row
DIR_BLOCK_LIMIT = 40            # identical 403/429/503 pages this many times = a block


def load_wordlist(path=None):
    """The bundled list, or a file of one path per line."""
    if path:
        with open(path, encoding="utf-8") as handle:
            items = [line.strip().lstrip("/") for line in handle]
        items = [i for i in items if i and not i.startswith("#")]
    else:
        items = DIR_WORDLIST
    return list(dict.fromkeys(items))


def _dir_request(url, timeout):
    """One GET, returning status, size and redirect target without keeping the body."""
    if RATE_DELAY:
        time.sleep(RATE_DELAY)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            length = resp.headers.get("Content-Length")
            return {"status": resp.status, "size": int(length) if length and length.isdigit() else len(body),
                    "redirect": "", "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536)
        except Exception:
            body = b""
        headers = exc.headers
        length = headers.get("Content-Length") if headers else None
        return {"status": exc.code,
                "size": int(length) if length and length.isdigit() else len(body),
                "redirect": (headers.get("Location", "") if headers else ""), "error": ""}
    except Exception as exc:
        return {"status": 0, "size": 0, "redirect": "", "error": type(exc).__name__}


def human_size(count):
    for unit in ("B", "kB", "MB"):
        if count < 1024 or unit == "MB":
            return f"{count:.0f} {unit}" if unit == "B" else f"{count / 1.0:.1f} {unit}"
        count /= 1024.0
    return f"{count:.1f} MB"


def dir_brute(hosts, paths, timeout, threads, quiet=False):
    """GET every path on every live host and keep what is not a 404.

    A random path is requested first: if the site answers it with a 200 of a
    given size, results of that shape are dropped as soft-404 noise. The scan
    stops early on HTTP 429 or on a run of network errors, and if most answers
    come back 403/429/503 the host is treated as blocking automated traffic and
    none of those paths are reported.
    """
    results, notes = [], []
    workers = max(1, min(threads, DIR_MAX_WORKERS))
    for host in hosts:
        if not host.alive:
            continue
        base = f"{host.scheme or 'https'}://{host.name}"
        nonce = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
        baseline = _dir_request(f"{base}/{nonce}", timeout)
        soft = baseline["status"] == 200
        pool = futures.ThreadPoolExecutor(max_workers=workers)
        pending = {pool.submit(_dir_request, f"{base}/{path}", timeout): path for path in paths}
        errors, statuses, blocked, host_rows = 0, {}, None, []
        try:
            for future in futures.as_completed(pending):
                path = pending[future]
                try:
                    row = future.result()
                except Exception:
                    row = {"status": 0, "size": 0, "redirect": "", "error": "worker"}
                if row["error"]:
                    errors += 1
                    if errors >= DIR_MAX_ERRORS:
                        notes.append(f"stopped after {DIR_MAX_ERRORS} network errors")
                        break
                    continue
                errors = 0
                if row["status"] == 429:
                    notes.append("stopped on HTTP 429 (rate limited)")
                    break
                statuses[row["status"]] = statuses.get(row["status"], 0) + 1
                if row["status"] in (403, 429, 503) and statuses[row["status"]] >= DIR_BLOCK_LIMIT:
                    blocked = row["status"]
                    notes.append(f"stopped: HTTP {row['status']} repeated {statuses[row['status']]} times "
                                 f"(rate limiting or a WAF)")
                    break
                if row["status"] in DIR_NOISE:
                    continue
                if soft and row["status"] == 200 and abs(row["size"] - baseline["size"]) <= 64:
                    continue
                host_rows.append({"host": host.name, "path": "/" + path, "status": row["status"],
                                  "size": row["size"], "redirect": row["redirect"]})
        finally:
            for future in pending:
                future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)

        total = sum(statuses.values())
        drop = {blocked} if blocked else set()
        for code in (403, 429, 503):
            if statuses.get(code, 0) >= 25 and statuses[code] >= 0.5 * max(total, 1):
                drop.add(code)
                notes.append(f"{statuses[code]}/{total} requests came back {code}: the host is blocking "
                             f"automated traffic, so those paths are not reported as directories")
        results.extend(r for r in host_rows if r["status"] not in drop)
    results.sort(key=lambda r: (r["status"], r["path"]))
    return results, "; ".join(dict.fromkeys(notes))


# --------------------------------------------------------------------------- #
# 6. parameter discovery (optional)
# --------------------------------------------------------------------------- #
PARAM_NAMES = """id page user user_id file path url redirect next q s search cat category product
item order debug admin test lang view action cmd exec template include dir download doc name email
token api_key key callback host target ref type mode format sort filter limit offset role uid pid
cid mid slug code message comment content data json xml src dest from to""".split()
PARAM_VALUE = "reconkit1"
PARAM_MAX_URLS = 5
PARAM_MAX_WORKERS = 5


def _snapshot(url, timeout):
    """Status, byte count and a hash of the first 8 kB of one response."""
    if RATE_DELAY:
        time.sleep(RATE_DELAY)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(8192)
            return {"status": resp.status, "size": len(body),
                    "fingerprint": hashlib.sha1(body).hexdigest(), "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(8192)
        except Exception:
            body = b""
        return {"status": exc.code, "size": len(body),
                "fingerprint": hashlib.sha1(body).hexdigest(), "error": ""}
    except Exception as exc:
        return {"status": 0, "size": 0, "fingerprint": "", "error": type(exc).__name__}


def param_scan(urls, timeout, threads, quiet=False):
    """Add ?name=value to each URL and keep the names that change the answer.

    Each URL is requested twice first. If those two identical requests differ,
    the page is dynamic and no parameter comparison is made for it, so a
    rotating nonce cannot look like a finding.
    """
    found, notes = [], []
    workers = max(1, min(threads, PARAM_MAX_WORKERS))
    for url in urls:
        first = _snapshot(url, timeout)
        second = _snapshot(url, timeout)
        if first["error"] or first["status"] == 0:
            continue
        if first["fingerprint"] != second["fingerprint"] or first["status"] != second["status"]:
            notes.append(f"{url}: changes between two identical requests, comparison skipped")
            continue
        joiner = "&" if "?" in url else "?"

        def probe(name):
            return name, _snapshot(f"{url}{joiner}{name}={PARAM_VALUE}", timeout)

        pool = futures.ThreadPoolExecutor(max_workers=workers)
        pending = [pool.submit(probe, name) for name in PARAM_NAMES]
        try:
            for future in futures.as_completed(pending):
                name, row = future.result()
                if row["error"]:
                    continue
                if row["status"] in (429, 503):
                    notes.append("stopped on HTTP 429/503 while probing parameters")
                    return found, "; ".join(dict.fromkeys(notes))
                if row["status"] == first["status"] and row["fingerprint"] == first["fingerprint"]:
                    continue
                found.append({"url": url, "param": name,
                              "baseline": f"{first['status']} {first['size']}B",
                              "with_param": f"{row['status']} {row['size']}B",
                              "changed": "status" if row["status"] != first["status"] else "body"})
        finally:
            for future in pending:
                future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
    return found, "; ".join(dict.fromkeys(notes))


# --------------------------------------------------------------------------- #
# 7. exposed-file checks (optional)
# --------------------------------------------------------------------------- #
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


# --------------------------------------------------------------------------- #
# 8. nuclei (optional)
# --------------------------------------------------------------------------- #
def nuclei_version(binary):
    import subprocess

    try:
        out = subprocess.run([binary, "-version"], capture_output=True, text=True, timeout=30)
    except Exception:
        return ""
    text = (out.stdout or "") + (out.stderr or "")
    match = re.search(r"Nuclei Engine Version:\s*(\S+)", text)
    return match.group(1) if match else ""


def run_nuclei(urls, limit_seconds):
    """Run nuclei with its default templates against the live URLs.

    Returns (findings, note, version). A missing binary is not an error: the
    rest of the scan has already finished and the note says how to install it.
    """
    import shutil
    import subprocess

    binary = shutil.which("nuclei")
    if not binary:
        return [], ("not installed - skipping "
                    "(install: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)"), ""
    version = nuclei_version(binary)
    if not urls:
        return [], "no live host to scan", version

    cmd = [binary, "-jsonl", "-silent", "-no-color", "-duc", "-retries", "1", "-timeout", "5"]
    for url in urls:
        cmd += ["-u", url]
    findings = []
    note = f"scanning {len(urls)} url(s)"
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        out, _ = proc.communicate(timeout=limit_seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        note = f"stopped after {limit_seconds:.0f}s"
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        info = row.get("info") or {}
        findings.append({
            "template": row.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": (info.get("severity") or "").lower(),
            "matched_at": row.get("matched-at") or row.get("host", ""),
            "type": row.get("type", ""),
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (order.get(f["severity"], 5), f["template"]))
    if not note.startswith("stopped"):
        note = f"{len(findings)} finding(s)"
    return findings, note, version


# --------------------------------------------------------------------------- #
# 8. verification checks (optional, read-only)
# --------------------------------------------------------------------------- #
# Everything here is a GET. Nothing is written, uploaded or executed, and no
# credential is ever submitted: a login form is reported, never tried.
SQL_ERRORS = [
    r"you have an error in your sql syntax", r"warning:\s*mysql", r"unclosed quotation mark",
    r"quoted string not properly terminated", r"pg_query\(\)", r"postgresql.*error",
    r"syntax error at or near", r"sqlite3\.operationalerror", r"sqlstate\[",
    r"ora-0\d{4}", r"odbc sql server driver", r"mysqlsyntaxerrorexception",
    r"sequelizedatabaseerror", r"microsoft ole db provider",
]
FILE_PARAMS = {"file", "path", "page", "doc", "document", "template", "include", "view", "dir",
               "download", "src", "load", "read", "lang", "filepath", "filename", "folder"}
REDIRECT_PARAMS = {"redirect", "next", "url", "return", "returnurl", "dest", "destination",
                   "target", "r", "u", "continue", "callback", "goto", "out", "link"}
CHECK_PARAMS = ["id", "page", "file", "path", "url", "redirect", "next", "view", "doc", "template",
                "include", "lang", "q", "s", "search", "name", "cat", "product", "item", "user",
                "cmd", "debug", "download", "dir", "src", "return", "target"]
FLAG_PATHS = ["/flag", "/flag.txt", "../../../../flag", "../../../../flag.txt",
              "php://filter/convert.base64-encode/resource=/flag.php", "../../../../flag.php"]
CHECK_MAX_PAIRS = 40
CHECK_MAX_WORKERS = 5
CHECK_TIMEOUT = 3.0
RATE_DELAY = 0.0    # seconds to wait before each request (--delay)
REQUEST_HEADERS = {}    # --header / --cookie, sent with every request


def _headers():
    """Headers for every request: the tool's user agent plus whatever the user passed."""
    merged = {"User-Agent": USER_AGENT}
    merged.update(REQUEST_HEADERS)
    return merged


def mask(value):
    """Show that a secret is there without printing it."""
    text = str(value)
    if len(text) <= 8:
        return text[:2] + "*" * max(1, len(text) - 2)
    return text[:4] + "*" * 8 + text[-2:]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _get(url, timeout):
    """GET without following redirects: status, location header and body text."""
    if RATE_DELAY:
        time.sleep(RATE_DELAY)
    req = urllib.request.Request(url, headers=_headers())
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return {"status": resp.status, "location": resp.headers.get("Location", ""),
                    "body": resp.read(16384).decode("utf-8", "replace"), "error": ""}
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(16384).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": exc.code, "location": (exc.headers.get("Location", "") if exc.headers else ""),
                "body": body, "error": ""}
    except Exception as exc:
        return {"status": 0, "location": "", "body": "", "error": type(exc).__name__}


def _with_param(url, param, value):
    """Set param=value on the URL, replacing the value if the URL already has it."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    encoded = urllib.parse.quote(value, safe="")
    rebuilt = []
    replaced = False
    for name, old_value in query:
        if name == param:
            rebuilt.append((name, encoded))
            replaced = True
        else:
            rebuilt.append((name, old_value))
    if not replaced:
        rebuilt.append((param, encoded))
    query_string = "&".join(f"{n}={v}" for n, v in rebuilt)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query_string, ""))


def _snippet(text, needle, span=60):
    index = text.lower().find(needle.lower())
    if index < 0:
        return ""
    return " ".join(text[max(0, index - span): index + span].split())[:180]


def discover_urls(base_urls, timeout, max_urls=12):
    """Collect same-host pages linked from the base pages (one level, capped).

    The checks and the parameter scan are only as good as the endpoints they
    know about, so pick up the links a browser would follow before scanning.
    """
    hosts = {urllib.parse.urlsplit(u).netloc for u in base_urls}
    found = list(base_urls)
    for url in base_urls:
        row = _get(url, timeout)
        if row["error"] or not row["body"] or row["status"] in (403, 429, 503):
            continue
        for href in re.findall(r"""href\s*=\s*["']([^"']+)["']""", row["body"], re.I):
            href = href.strip()
            if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            full = urllib.parse.urljoin(url, href)
            parts = urllib.parse.urlsplit(full)
            if parts.scheme not in ("http", "https") or parts.netloc not in hosts:
                continue
            clean = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            if clean not in found:
                found.append(clean)
            if len(found) >= max_urls:
                return found
    return found


def _password_form(body):
    """The <form> tag that actually wraps the password input, or ""."""
    lowered = body.lower()
    index = lowered.find("password")
    if index < 0:
        return ""
    start = lowered.rfind("<form", 0, index)
    if start < 0:
        return ""
    end = lowered.find(">", start)
    if end < 0:
        return ""
    return " ".join(body[start:end + 1].split())


def check_target(url, param, timeout):
    """Run the read-only checks for one parameter and return findings."""
    found = []
    baseline = _get(_with_param(url, param, "reconkit"), timeout)
    if baseline["error"] or baseline["status"] in (403, 429, 503):
        return found, "blocked"

    # --- SQL injection, error based
    for payload in ("reconkit'", "reconkit'-- -", "reconkit\""):
        row = _get(_with_param(url, param, payload), timeout)
        if row["error"]:
            continue
        if row["status"] in (429, 503):
            return found, "throttled"
        lowered = row["body"].lower()
        for pattern in SQL_ERRORS:
            if re.search(pattern, lowered) and not re.search(pattern, baseline["body"].lower()):
                found.append({"type": "sqli", "url": url, "param": param, "payload": payload,
                              "evidence": _snippet(row["body"], pattern.strip("\\"), 80) or pattern,
                              "detail": "database error string appeared only after the quote"})
                break
        if found and found[-1]["type"] == "sqli":
            break

    # --- reflected XSS
    marker = "rkx" + "".join(random.choice(string.ascii_lowercase) for _ in range(8))
    payload = f'"><{marker}>'
    row = _get(_with_param(url, param, payload), timeout)
    if not row["error"] and row["status"] not in (429, 503):
        if f"<{marker}>" in row["body"] and f"<{marker}>" not in baseline["body"]:
            found.append({"type": "xss", "url": url, "param": param, "payload": payload,
                          "evidence": _snippet(row["body"], marker, 70),
                          "detail": "marker came back unencoded inside the page"})

    # --- local file inclusion
    if param.lower() in FILE_PARAMS:
        for payload in ("../../../../etc/passwd", "....//....//....//....//etc/passwd", "/etc/passwd"):
            row = _get(_with_param(url, param, payload), timeout)
            if row["error"]:
                continue
            if row["status"] in (429, 503):
                return found, "throttled"
            if re.search(r"root:[x*]?:0:0", row["body"]):
                found.append({"type": "lfi", "url": url, "param": param, "payload": payload,
                              "evidence": _snippet(row["body"], "root:", 90),
                              "detail": "/etc/passwd was returned by the server"})
                for flag_path in FLAG_PATHS:
                    hit = _get(_with_param(url, param, flag_path), timeout)
                    if hit["error"] or not hit["body"]:
                        continue
                    body = hit["body"]
                    if "convert.base64-encode" in flag_path:
                        try:
                            import base64
                            body = base64.b64decode(body.strip().split()[-1]).decode("utf-8", "replace")
                        except Exception:
                            continue
                    match = re.search(r"[A-Za-z0-9_]{2,}\{[^}]{4,}\}", body)
                    if match:
                        found.append({"type": "flag", "url": url, "param": param, "payload": flag_path,
                                      "evidence": match.group(0)[:200],
                                      "detail": f"flag-shaped string read from {flag_path}"})
                    elif "<?php" in body and flag_path.endswith(".php"):
                        found.append({"type": "flag", "url": url, "param": param, "payload": flag_path,
                                      "evidence": " ".join(body.split())[:200],
                                      "detail": f"source of {flag_path} was readable"})
                break

    # --- open redirect
    if param.lower() in REDIRECT_PARAMS:
        payload = "https://example.com/reconkit-redirect"
        row = _get(_with_param(url, param, payload), timeout)
        if not row["error"] and row["status"] in (301, 302, 303, 307, 308):
            if "example.com" in row["location"]:
                found.append({"type": "open-redirect", "url": url, "param": param, "payload": payload,
                              "evidence": f"{row['status']} Location: {row['location'][:120]}",
                              "detail": "the server redirected to a domain the caller supplied"})

    # --- login form (detected, never tried)
    if re.search(r"<input[^>]+type=[\"']?password", baseline["body"], re.I):
        form = _password_form(baseline["body"])
        found.append({"type": "login-form", "url": url, "param": "",
                      "payload": "",
                      "evidence": (form[:200] if form else "password input present"),
                      "detail": "login form found - no credentials were tried"})
    return found, ""


def run_checks(urls, params, timeout, threads, quiet=False):
    """Pick the (url, param) pairs worth checking, then verify each one."""
    pairs = []
    for row in params or []:
        pairs.append((row["url"], row["param"]))
    for name in CHECK_PARAMS:
        for url in urls:
            pairs.append((url, name))
    pairs = list(dict.fromkeys(pairs))[:CHECK_MAX_PAIRS]
    findings, notes, blocked = [], [], 0
    for url, param in pairs:
        rows, note = check_target(url, param, timeout)
        findings.extend(rows)
        if note == "throttled":
            notes.append("stopped on HTTP 429/503 during checks")
            break
        if note == "blocked":
            blocked += 1
            if blocked >= 5:
                notes.append("stopped: the host answered 403/429 to the first checks (blocked)")
                break
    unique, seen = [], set()
    for row in findings:
        key = (row["type"], row["url"], row["evidence"][:60] if row["type"] == "flag" else "")
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return unique, "; ".join(dict.fromkeys(notes)), len(pairs)


# --------------------------------------------------------------------------- #
# historical urls (wayback) and javascript analysis
# --------------------------------------------------------------------------- #
WAYBACK_LIMIT = 300        # how many rows to ask the CDX API for
WAYBACK_PROBE = 25         # how many of those to actually probe
JS_MAX_FILES = 12
ASSET_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2",
                  ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip", ".gz", ".map", ".bmp")
ENDPOINT_PATTERNS = [
    re.compile(r"""["'`](/(?:api|v1|v2|v3|graphql|rest|admin|internal|auth|user|users|account|"
                 r"upload|download|search|login|logout)[A-Za-z0-9_\-./?=&%]*)["'`]"""),
    re.compile(r"""["'`](https?://[A-Za-z0-9_.\-]+/[A-Za-z0-9_\-./]*)["'`]"""),
]
SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("stripe-live-key", re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("stripe-test-key", re.compile(r"sk_test_[0-9A-Za-z]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("generic-secret", re.compile(
        r"""(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key)\s*[:=]\s*"""
        r"""["']([A-Za-z0-9_\-]{16,})["']""")),
]


def wayback_urls(domain, timeout, limit=WAYBACK_LIMIT):
    """Historical URLs for the domain from the Wayback CDX API, minus the obvious assets."""
    query = ("https://web.archive.org/cdx/search/cdx?url=" + urllib.parse.quote(domain + "/*")
             + "&output=json&collapse=urlkey&fl=original&limit=" + str(limit))
    try:
        with urllib.request.urlopen(urllib.request.Request(query, headers=_headers()),
                                    timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except Exception as exc:
        return [], f"unavailable ({type(exc).__name__})"
    try:
        rows = json.loads(raw)
    except Exception:
        return [], "unavailable (unreadable answer)"
    if not isinstance(rows, list) or len(rows) < 2:
        return [], "no rows"
    urls = []
    for row in rows[1:]:
        url = (row[0] if isinstance(row, list) and row else "").strip()
        if not url or url.lower().split("?")[0].endswith(ASSET_SUFFIXES):
            continue
        urls.append(url)
    return list(dict.fromkeys(urls)), ""


def js_files(urls, timeout, max_files=JS_MAX_FILES):
    """Same-host .js files referenced by these pages."""
    found = []
    hosts = {urllib.parse.urlsplit(u).netloc for u in urls}
    for url in urls:
        row = _get(url, timeout)
        if row["error"] or not row["body"]:
            continue
        for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", row["body"], re.I):
            full = urllib.parse.urljoin(url, src.strip())
            parts = urllib.parse.urlsplit(full)
            if parts.scheme not in ("http", "https") or parts.netloc not in hosts:
                continue
            if not parts.path.lower().endswith(".js"):
                continue
            clean = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            if clean not in found:
                found.append(clean)
            if len(found) >= max_files:
                return found
    return found


def js_scan(urls, timeout, max_files=JS_MAX_FILES):
    """Read the page's own scripts: endpoint-looking strings and likely secrets."""
    files = js_files(urls, timeout, max_files)
    endpoints, secrets, notes = [], [], []
    for file_url in files:
        if RATE_DELAY:
            time.sleep(RATE_DELAY)
        try:
            with urllib.request.urlopen(urllib.request.Request(file_url, headers=_headers()),
                                        timeout=timeout) as resp:
                body = resp.read(400000).decode("utf-8", "replace")
        except Exception as exc:
            notes.append(f"{file_url}: {type(exc).__name__}")
            continue
        for pattern in ENDPOINT_PATTERNS:
            for hit in pattern.findall(body):
                if hit not in endpoints:
                    endpoints.append(hit)
        for label, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(body):
                token = match.group(1) if match.groups() else match.group(0)
                line = body[max(0, match.start() - 40): match.end() + 40]
                secrets.append({"file": file_url, "kind": label, "masked": mask(token),
                                "context": " ".join(line.split())[:160].replace(token, mask(token))})
                break
    return {"files": files, "endpoints": endpoints[:40], "secrets": secrets, "notes": notes}


# --------------------------------------------------------------------------- #
# ranking (used by --ctf)
# --------------------------------------------------------------------------- #
CHECK_ORDER = {"flag": 0, "lfi": 1, "sqli": 2, "xss": 3, "open-redirect": 4, "login-form": 5}


def rank_results(exposed, checks, params, dirs):
    """Order what was found by how likely it is to be the thing worth reading first."""
    ranked = []
    for row in exposed or []:
        ranked.append({"kind": "exposed-file", "weight": 0,
                       "label": f"{row['host']}{row['path']} ({row['check']}, {human_size(row['size'])})",
                       "detail": "file served publicly"})
    for row in sorted(checks or [], key=lambda c: CHECK_ORDER.get(c["type"], 9)):
        ranked.append({"kind": row["type"], "weight": CHECK_ORDER.get(row["type"], 9),
                       "label": _target(row), "detail": row["evidence"][:160]})
    for row in params or []:
        ranked.append({"kind": "parameter", "weight": 20,
                       "label": _target(row),
                       "detail": f"{row['baseline']} -> {row['with_param']}"})
    for row in dirs or []:
        ranked.append({"kind": "path", "weight": 30,
                       "label": f"{row['host']}{row['path']}",
                       "detail": f"HTTP {row['status']}, {human_size(row['size'])}"})
    ranked.sort(key=lambda r: r["weight"])
    return ranked


# --------------------------------------------------------------------------- #
# 9. report export
# --------------------------------------------------------------------------- #
def _h(value):
    import html as _html

    return _html.escape(str(value))


def _target(row):
    """url?param as the user would type it, without doubling an existing query."""
    if not row.get("param"):
        return row["url"]
    parts = urllib.parse.urlsplit(row["url"])
    if row["param"] in urllib.parse.parse_qs(parts.query, keep_blank_values=True):
        return row["url"]
    joiner = "&" if parts.query else "?"
    return f"{row['url']}{joiner}{row['param']}"


def write_reports(payload, out_dir="."):
    """Write a self-contained HTML report and a markdown copy. Returns both paths."""
    stamp = time.strftime("%Y%m%d-%H%M")
    name = re.sub(r"[^A-Za-z0-9.-]+", "_", payload["target"])
    base = os.path.join(out_dir, f"reconkit-report-{name}-{stamp}")
    hosts = payload["hosts"]
    dirs = payload.get("dirs") or []
    params = payload.get("params") or []
    exposed = payload.get("exposed") or []
    checks = payload.get("checks") or []
    ranked = payload.get("ranked") or []
    nuclei = payload.get("nuclei") or {}
    findings = nuclei.get("findings") or []

    host_rows = "".join(
        f"<tr><td>{_h(h['name'])}</td><td>{h['status'] or '-'}</td><td>{_h(h['scheme'] or '-')}</td>"
        f"<td>{_h(h['server'] or '-')}</td><td>{_h(', '.join(h['tech']) or '-')}</td>"
        f"<td>{_h(h['title'] or h['error'] or '-')}</td></tr>" for h in hosts) or "<tr><td colspan=6>none</td></tr>"
    port_rows = "".join(
        f"<tr><td>{_h(h['name'])}</td><td>{', '.join(str(p) for p in h['ports']) or 'none'}</td></tr>"
        for h in hosts) or "<tr><td colspan=2>none</td></tr>"
    dir_rows = "".join(
        f"<tr><td>{_h(d['host'] + d['path'])}</td><td>{d['status']}</td><td>{human_size(d['size'])}</td>"
        f"<td>{_h(d['redirect'] or '-')}</td></tr>" for d in dirs) or "<tr><td colspan=4>none</td></tr>"
    param_rows = "".join(
        f"<tr><td>{_h(pa['url'])}</td><td>{_h(pa['param'])}</td><td>{_h(pa['baseline'])}</td>"
        f"<td>{_h(pa['with_param'])}</td><td>{_h(pa['changed'])}</td></tr>" for pa in params) or "<tr><td colspan=5>none</td></tr>"
    check_rows = "".join(
        f"<tr><td>{_h(c['type'])}</td><td>{_h(c['url'])}</td><td>{_h(c['param'] or '-')}</td>"
        f"<td>{_h(c['payload'] or '-')}</td><td>{_h(c['evidence'])}</td></tr>" for c in checks) or "<tr><td colspan=5>none</td></tr>"
    exposed_rows = "".join(
        f"<tr><td>{_h(e['host'] + e['path'])}</td><td>{e['status']}</td><td>{human_size(e['size'])}</td>"
        f"<td>{_h(e['check'])}</td></tr>" for e in exposed) or "<tr><td colspan=4>none</td></tr>"
    nuclei_rows = "".join(
        f"<tr><td>{_h(f['severity'])}</td><td>{_h(f['template'])}</td><td>{_h(f['name'])}</td>"
        f"<td>{_h(f['matched_at'])}</td></tr>" for f in findings) or "<tr><td colspan=4>none</td></tr>"
    nuclei_line = (f"nuclei {nuclei.get('version') or ''}, {len(findings)} finding(s)"
                   if nuclei.get("ran") else "not run")

    wb_rows = "".join(
        f"<tr><td>{_h(row['url'])}</td><td>{_h(', '.join(row['params']) or '-')}</td></tr>"
        for row in (payload.get("wayback") or [])) or "<tr><td colspan=2>none</td></tr>"
    jsdata = payload.get("js") or None
    js_block = ""
    if jsdata is not None:
        js_block = ("<h2>JavaScript</h2><p class=note>files read: "
                    + str(len(jsdata["files"])) + "</p><ul>"
                    + "".join(f"<li><code>{_h(e)}</code></li>" for e in jsdata["endpoints"])
                    + "".join(f"<li><b>{_h(sec['kind'])}</b> {_h(sec['masked'])} "
                              f"<span class=note>{_h(sec['file'])} - {_h(sec['context'])}</span></li>"
                              for sec in jsdata["secrets"])
                    + "</ul>")
    wayback_block = ""
    if payload.get("wayback") is not None:
        wayback_block = ("<h2>Wayback URLs</h2><table><tr><th>URL</th><th>Parameters seen</th></tr>"
                         + wb_rows + "</table>")

    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>reconkit report - {_h(payload['target'])}</title>
<style>
 body {{ font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        color: #1d2430; max-width: 980px; margin: 0 auto; padding: 32px 20px 60px; }}
 h1 {{ font-size: 26px; margin: 0 0 4px; }}
 .sub {{ color: #667085; margin: 0 0 24px; }}
 h2 {{ font-size: 18px; margin: 32px 0 8px; border-bottom: 1px solid #e4e7ec; padding-bottom: 6px; }}
 table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
 th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #eef0f3; vertical-align: top; }}
 th {{ background: #f7f8fa; font-weight: 600; }}
 code {{ background: #f4f5f7; padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
 .note {{ color: #667085; font-size: 12px; margin-top: 6px; }}
</style></head><body>
<h1>reconkit report</h1>
<p class="sub">{_h(payload['target'])} &middot; {_h(payload['scanned_at'])} &middot; reconkit {_h(payload['tool']['version'])}</p>
{("<h2>Start here</h2><ol>" + "".join(f"<li><b>[{_h(r['kind'])}]</b> {_h(r['label'])}<br><span class=note>{_h(r['detail'])}</span></li>" for r in ranked[:8]) + "</ol>") if ranked else ""}
<h2>Summary</h2>
<table>
 <tr><th>Hosts alive</th><td>{sum(1 for h in hosts if h['status'])}/{len(hosts)}</td></tr>
 <tr><th>Open ports</th><td>{sum(len(h['ports']) for h in hosts)}</td></tr>
 <tr><th>Directories found</th><td>{len(dirs)}</td></tr>
 <tr><th>Parameters that changed a response</th><td>{len(params)}</td></tr>
 <tr><th>Exposed files</th><td>{len(exposed)}</td></tr>
 <tr><th>Verified findings</th><td>{len(checks)}</td></tr>
 <tr><th>Nuclei</th><td>{_h(nuclei_line)}</td></tr>
</table>
<h2>Hosts</h2>
<table><tr><th>Host</th><th>Status</th><th>Scheme</th><th>Server</th><th>Tech</th><th>Title</th></tr>{host_rows}</table>
<h2>Open ports</h2>
<table><tr><th>Host</th><th>Ports</th></tr>{port_rows}</table>
<h2>Directories</h2>
<table><tr><th>Path</th><th>Status</th><th>Size</th><th>Redirect</th></tr>{dir_rows}</table>
<h2>Parameters</h2>
<table><tr><th>URL</th><th>Parameter</th><th>Baseline</th><th>With parameter</th><th>Changed</th></tr>{param_rows}</table>
<h2>Verified findings</h2>
<table><tr><th>Type</th><th>URL</th><th>Parameter</th><th>Payload</th><th>Evidence</th></tr>{check_rows}</table>
{wayback_block}
{js_block}
<h2>Exposed files</h2>
<table><tr><th>Path</th><th>Status</th><th>Size</th><th>Content check</th></tr>{exposed_rows}</table>
<h2>Nuclei findings</h2>
<table><tr><th>Severity</th><th>Template</th><th>Name</th><th>Matched at</th></tr>{nuclei_rows}</table>
<p class="note">Generated by reconkit {_h(payload['tool']['version'])}. Only what the server actually answered is
listed here; nothing is inferred. Use it only on systems you own or are authorised to test.</p>
</body></html>
"""
    html_path = base + ".html"
    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(html)

    md = [f"# reconkit report - {payload['target']}", "",
          f"- Scanned: {payload['scanned_at']}",
          f"- Tool: reconkit {payload['tool']['version']}",
          f"- Hosts alive: {sum(1 for h in hosts if h['status'])}/{len(hosts)}",
          f"- Open ports: {sum(len(h['ports']) for h in hosts)}",
          f"- Directories: {len(dirs)} | Parameters: {len(params)} | Exposed files: {len(exposed)} | Findings: {len(checks)}",
          f"- Nuclei: {nuclei_line}", "", "## Hosts", "",
          "| Host | Status | Scheme | Server | Tech | Title |", "| --- | --- | --- | --- | --- | --- |"]
    for h in hosts:
        md.append(f"| {h['name']} | {h['status'] or '-'} | {h['scheme'] or '-'} | {h['server'] or '-'} | "
                  f"{', '.join(h['tech']) or '-'} | {h['title'] or h['error'] or '-'} |")
    md += ["", "## Directories", "", "| Path | Status | Size | Redirect |", "| --- | --- | --- | --- |"]
    md += [f"| {d['host'] + d['path']} | {d['status']} | {human_size(d['size'])} | {d['redirect'] or '-'} |" for d in dirs] or ["| none | | | |"]
    md += ["", "## Parameters", "", "| URL | Parameter | Baseline | With parameter | Changed |", "| --- | --- | --- | --- | --- |"]
    md += [f"| {pa['url']} | {pa['param']} | {pa['baseline']} | {pa['with_param']} | {pa['changed']} |" for pa in params] or ["| none | | | | |"]
    if ranked:
        md += ["", "## Start here", ""]
        md += [f"{i}. **[{r['kind']}]** {r['label']} - {r['detail']}" for i, r in enumerate(ranked[:8], 1)]
    md += ["", "## Verified findings", "", "| Type | URL | Parameter | Payload | Evidence |", "| --- | --- | --- | --- | --- |"]
    md += [f"| {c['type']} | {c['url']} | {c['param'] or '-'} | {c['payload'] or '-'} | {c['evidence']} |" for c in checks] or ["| none | | | | |"]
    md += ["", "## Exposed files", "", "| Path | Status | Size | Check |", "| --- | --- | --- | --- |"]
    md += [f"| {e['host'] + e['path']} | {e['status']} | {human_size(e['size'])} | {e['check']} |" for e in exposed] or ["| none | | | |"]
    wb = payload.get("wayback")
    if wb is not None:
        md += ["", "## Wayback URLs", "", "| URL | Parameters seen |", "| --- | --- |"]
        md += [f"| {row['url']} | {', '.join(row['params']) or '-'} |" for row in wb] or ["| none | |"]
    jsdata = payload.get("js")
    if jsdata is not None:
        md += ["", "## JavaScript", "", f"Files read: {len(jsdata['files'])}", ""]
        md += ["| Endpoint |", "| --- |"]
        md += [f"| {e} |" for e in jsdata["endpoints"]] or ["| none |"]
        if jsdata["secrets"]:
            md += ["", "| Likely secret | Masked value | File | Context |", "| --- | --- | --- | --- |"]
            md += [f"| {sec['kind']} | {sec['masked']} | {sec['file']} | {sec['context']} |"
                   for sec in jsdata["secrets"]]
    md += ["", "## Nuclei findings", "", "| Severity | Template | Name | Matched at |", "| --- | --- | --- | --- |"]
    md += [f"| {f['severity']} | {f['template']} | {f['name']} | {f['matched_at']} |" for f in findings] or ["| none | | | |"]
    md += ["", "_Only what the server answered is listed; nothing is inferred._", ""]
    md_path = base + ".md"
    with open(md_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(md))
    return {"html": html_path, "markdown": md_path}


# --------------------------------------------------------------------------- #
# reporting
# --------------------------------------------------------------------------- #
def print_summary(domain, hosts, ports, elapsed, nuclei=None, dirs=None, params=None,
                  exposed=None, checks=None, ranked=None, wayback=None, js=None):
    width = max([len(h.name) for h in hosts] + [12])
    tech_width = 28
    print()
    print(f"reconkit - {domain} - {len(hosts)} host(s) - {elapsed:.1f}s")
    print()
    print(f"{'HOST':<{width}}  {'STATUS':>6}  {'SCHEME':<6}  {'SERVER':<12}  "
          f"{'TECH':<{tech_width}}  TITLE")
    print("-" * (width + tech_width + 64))
    for host in hosts:
        status = str(host.status) if host.status else "-"
        server = (host.server or "-")[:12]
        tech = ", ".join(host.tech) if host.tech else "-"
        if len(tech) > tech_width:
            tech = tech[: tech_width - 3] + "..."
        title = host.title or host.error or "-"
        print(f"{host.name:<{width}}  {status:>6}  {(host.scheme or '-'):<6}  {server:<12}  "
              f"{tech:<{tech_width}}  {title}")
    if ports:
        print()
        print(f"{'HOST':<{width}}  OPEN TCP PORTS")
        print("-" * (width + 20))
        for host in hosts:
            if host.ports:
                print(f"{host.name:<{width}}  {', '.join(str(p) for p in host.ports)}")
            elif host.ip:
                print(f"{host.name:<{width}}  none of {','.join(str(p) for p in ports)}")
    alive = sum(1 for h in hosts if h.alive)
    line = f"summary: {alive}/{len(hosts)} alive, {sum(len(h.ports) for h in hosts)} open port(s)"
    if dirs is not None:
        line += f", {len(dirs)} path(s)"
    if params is not None:
        line += f", {len(params)} parameter(s)"
    if exposed is not None:
        line += f", {len(exposed)} exposed file(s)"
    if checks is not None:
        line += f", {len(checks)} finding(s)"
    if nuclei and nuclei.get("ran"):
        if nuclei.get("installed"):
            line += f", {len(nuclei['findings'])} nuclei finding(s)"
        else:
            line += ", nuclei skipped (not installed)"
    print()
    print(line)

    if ranked:
        print()
        print("START HERE")
        print("-" * min(100, width + 46))
        if ranked:
            for index, row in enumerate(ranked[:8], 1):
                print(f"{index}. [{row['kind']}] {row['label']}")
                print(f"   {row['detail']}")
        else:
            print("nothing stood out")

    if wayback is not None:
        print()
        print(f"WAYBACK ({len(wayback)} historical url(s) kept)")
        print("-" * min(100, width + 46))
        if wayback:
            for row in wayback[:25]:
                extra = f"  params: {', '.join(row['params'])}" if row["params"] else ""
                print(f"{row['url'][:110]}{extra}")
        else:
            print("none found")

    if js is not None:
        print()
        print(f"JAVASCRIPT ({len(js['files'])} file(s) read)")
        print("-" * min(100, width + 46))
        if js["files"]:
            for endpoint in js["endpoints"][:20]:
                print(f"endpoint   {endpoint[:110]}")
            for secret in js["secrets"]:
                print(f"secret?    {secret['kind']} {secret['masked']}  in {secret['file'][:70]}")
            if not js["endpoints"] and not js["secrets"]:
                print("nothing endpoint- or secret-shaped in those files")
        else:
            print("no same-host .js files on the pages checked")

    with_tech = [h for h in hosts if h.tech]
    if with_tech:
        print()
        print("TECH STACK")
        print("-" * min(100, width + 2 + 60))
        for host in with_tech:
            print(f"{host.name:<{width}}  {', '.join(host.tech)}")

    if dirs is not None:
        print()
        print(f"DIRECTORIES ({len(dirs)} found)")
        print("-" * min(100, width + 46))
        if dirs:
            print(f"{'PATH':<{width + 22}}  {'STATUS':>6}  {'SIZE':>9}  REDIRECT")
            for row in dirs:
                path = row["host"] + row["path"]
                if len(path) > width + 22:
                    path = path[: width + 19] + "..."
                print(f"{path:<{width + 22}}  {row['status']:>6}  {human_size(row['size']):>9}  "
                      f"{row['redirect'] or '-'}")
        else:
            print("no path answered with anything other than 404/410")

    if params is not None:
        print()
        print(f"PARAMETERS ({len(params)} changed the response)")
        print("-" * min(100, width + 46))
        if params:
            for row in params:
                print(f"{row['url']}?{row['param']}  {row['baseline']} -> {row['with_param']} "
                      f"({row['changed']} changed)")
        else:
            print("none")

    if exposed is not None:
        print()
        print(f"EXPOSED FILES ({len(exposed)} confirmed by content)")
        print("-" * min(100, width + 46))
        if exposed:
            for row in exposed:
                print(f"{row['host'] + row['path']:<{width + 22}}  {row['status']:>6}  "
                      f"{human_size(row['size']):>9}  {row['check']}")
        else:
            print("none")

    if checks is not None:
        print()
        print(f"FINDINGS ({len(checks)})")
        print("-" * min(100, width + 46))
        if checks:
            for row in checks:
                target = _target(row)
                print(f"[{row['type']}] {target}")
                print(f"    payload : {row['payload'] or '-'}")
                print(f"    evidence: {row['evidence']}")
        else:
            print("none")

    if nuclei and nuclei.get("ran") and not nuclei.get("installed"):
        print()
        print("NUCLEI")
        print("-" * 40)
        print("skipped: nuclei is not installed (install command in the README)")
    elif nuclei and nuclei.get("ran"):
        label = f"NUCLEI FINDINGS (nuclei {nuclei.get('version') or ''})".replace(" )", ")")
        print()
        print(label)
        print("-" * min(100, max(len(label), 40)))
        if nuclei["findings"]:
            for finding in nuclei["findings"]:
                print(f"[{finding['severity'] or 'unknown'}] {finding['template']}: "
                      f"{finding['name']} - {finding['matched_at']}")
        else:
            print("none")


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="reconkit",
        description="Enumerate subdomains, probe live hosts, scan a few TCP ports "
                    "and print one summary. Only test domains you own or are authorised to test.",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("-d", "--domain", help="domain to start from, e.g. example.com")
    target.add_argument("-f", "--hosts-file", help="file with one host per line; skips enumeration")
    parser.add_argument("--sources", default="crt,brute",
                        help="comma list: crt, brute, subfinder, hackertarget (default: crt,brute)")
    parser.add_argument("-p", "--ports", default=DEFAULT_PORTS,
                        help=f"comma list of TCP ports to test (default: {DEFAULT_PORTS}); use '' to skip")
    parser.add_argument("-t", "--threads", type=int, default=20, help="worker threads (default: 20)")
    parser.add_argument("--timeout", type=float, default=5.0, help="per-request timeout in seconds (default: 5)")
    parser.add_argument("--limit", type=int, default=200, help="max hosts to probe (default: 200)")
    parser.add_argument("--enum-only", action="store_true", help="list subdomains and stop")
    parser.add_argument("--dir-brute", action="store_true",
                        help="also request common paths on each live host (bundled list, "
                             "override with --dir-wordlist)")
    parser.add_argument("--dir-wordlist",
                        help="file of paths, one per line, to use instead of the bundled list")
    parser.add_argument("--params", action="store_true",
                        help="probe common parameter names on live pages and report the ones "
                             "that change the response")
    parser.add_argument("--exposed", action="store_true",
                        help="check well-known sensitive files (.git/HEAD, .env, backups) and keep "
                             "only the ones whose content really matches")
    parser.add_argument("--checks", action="store_true",
                        help="verify common web issues on the live pages: error-based SQLi, reflected "
                             "XSS, local file inclusion, open redirect and login forms (GET only, "
                             "nothing is written or submitted)")
    parser.add_argument("--ctf", action="store_true",
                        help="CTF mode: turn on path brute, parameters, exposed files, checks and "
                             "nuclei, and rank what was found at the top of the summary")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to wait before each request, to keep the rate low (default: 0)")
    parser.add_argument("--wayback", action="store_true",
                        help="pull historical URLs for the domain from the Wayback CDX API and probe them")
    parser.add_argument("--js", action="store_true",
                        help="read the site's own JavaScript for endpoints and likely secrets")
    parser.add_argument("-H", "--header", action="append", default=[], metavar="NAME: VALUE",
                        help="extra request header, repeatable (e.g. -H 'Authorization: Bearer ...')")
    parser.add_argument("--cookie", default="",
                        help="cookie header to send with every request, e.g. 'session=...'")
    parser.add_argument("--no-report", action="store_true",
                        help="do not write the HTML and markdown report (written by default)")
    parser.add_argument("--nuclei", action="store_true",
                        help="also run nuclei against the live hosts with its default templates")
    parser.add_argument("--nuclei-timeout", type=float, default=300,
                        help="overall limit for the nuclei run in seconds (default: 300)")
    parser.add_argument("-o", "--json-out", help="write the full result to this JSON file")
    parser.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    started = time.time()
    global RATE_DELAY, REQUEST_HEADERS
    RATE_DELAY = max(0.0, args.delay)
    for raw in args.header or []:
        name, _, value = raw.partition(":")
        if name.strip() and value.strip():
            REQUEST_HEADERS[name.strip()] = value.strip()
    if args.cookie.strip():
        REQUEST_HEADERS["Cookie"] = args.cookie.strip()
    if args.ctf:
        args.dir_brute = args.params = args.exposed = args.checks = args.nuclei = True
    ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()] if args.ports else []
    total_steps = 4
    for wanted in (args.dir_brute, args.params, args.exposed, args.checks, args.nuclei):
        if wanted and not args.enum_only:
            total_steps += 1
    if (args.params or args.checks) and not args.enum_only:
        total_steps += 1    # link discovery
    if args.wayback and not args.enum_only:
        total_steps += 1
    if args.js and not args.enum_only:
        total_steps += 1
    step = 4

    if args.hosts_file:
        with open(args.hosts_file, encoding="utf-8") as handle:
            names = sorted({line.strip().lower() for line in handle if line.strip()})
        domain = args.hosts_file
        log(f"1/{total_steps}", f"{len(names)} host(s) read from {args.hosts_file}", args.quiet)
    else:
        domain = args.domain.strip().lower().strip(".")
        sources = [s.strip() for s in args.sources.split(",") if s.strip()]
        names = enumerate_subdomains(domain, sources, args.timeout, args.quiet, total_steps)
        log(f"1/{total_steps}", f"total ........ {len(names)} host(s) (base domain included)", args.quiet)

    if args.limit and len(names) > args.limit:
        names = names[: args.limit]
        log(f"1/{total_steps}", f"limit ........ probing the first {args.limit} hosts", args.quiet)

    if args.enum_only:
        for name in names:
            print(name)
        if not args.quiet:
            print()
            print("[*] enum-only: stopping after enumeration - no probe, no port scan, "
                  "no technology fingerprint, no nuclei" + ("" if args.nuclei else ""))
        return 0

    log(f"2/{total_steps}", f"resolving {len(names)} host(s)", args.quiet)
    resolved = resolve(names, args.threads)
    hosts = [Host(name=n, ip=resolved[n]) for n in names]
    unresolved = [h.name for h in hosts if not h.ip]
    if unresolved:
        log(f"2/{total_steps}", f"{len(unresolved)} did not resolve", args.quiet)

    log(f"3/{total_steps}", "probing http and https", args.quiet)
    with futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
        hosts = list(pool.map(lambda h: http_probe(h, h.ip, args.timeout), hosts))

    if ports:
        log(f"4/{total_steps}", f"scanning {len(ports)} port(s): {args.ports}", args.quiet)
        for host in hosts:
            if host.ip:
                host.ports = scan_ports(host.ip, ports, min(args.timeout, 2.0), args.threads)
    else:
        log(f"4/{total_steps}", "port scan skipped", args.quiet)

    dirs = None
    if args.dir_brute:
        wordlist = load_wordlist(args.dir_wordlist)
        live = [h for h in hosts if h.alive and h.status not in (403, 429, 503)]
        if len(live) < sum(1 for h in hosts if h.alive):
            log(f"{step + 1}/{total_steps}",
                "dirs ......... skipped a host that answered 403/429 at probe time (blocked)", args.quiet)
        dirs, dir_note = dir_brute(live, wordlist, min(args.timeout, 3.0), args.threads, args.quiet)
        step += 1
        note = f" ({dir_note})" if dir_note else ""
        log(f"{step}/{total_steps}",
            f"dirs ......... {len(wordlist)} path(s) x {len(live)} host(s) -> {len(dirs)} found{note}",
            args.quiet)

    params = None
    seed_urls = [f"{h.scheme or 'https'}://{h.name}/" for h in hosts
                 if h.alive and h.status not in (403, 429, 503)]
    check_urls = seed_urls
    if seed_urls and (args.params or args.checks):
        check_urls = discover_urls(seed_urls, min(args.timeout, CHECK_TIMEOUT))
        step += 1
        log(f"{step}/{total_steps}",
            f"links ........ {len(check_urls) - len(seed_urls)} extra page(s) linked from the front page",
            args.quiet)

    wayback = None
    if args.wayback and not args.enum_only:
        history, wb_note = wayback_urls(domain, max(args.timeout, 10))
        wayback = []
        for url in history[:WAYBACK_PROBE]:
            seen = sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query))
            wayback.append({"url": url, "params": seen})
        same = {urllib.parse.urlsplit(u).netloc for u in seed_urls}
        extra = [row["url"] for row in wayback
                 if urllib.parse.urlsplit(row["url"]).netloc in same]
        check_urls = list(dict.fromkeys(list(check_urls) + extra))[:40]
        step += 1
        note = f" ({wb_note})" if wb_note else ""
        log(f"{step}/{total_steps}",
            f"wayback ...... {len(history)} historical url(s), {len(wayback)} kept, "
            f"{len(extra)} added to the probe list{note}", args.quiet)

    js = None
    if args.js and not args.enum_only:
        js = js_scan(check_urls[:5], min(args.timeout, CHECK_TIMEOUT))
        base = seed_urls[0].rstrip("/") if seed_urls else ""
        for endpoint in js["endpoints"]:
            if endpoint.startswith("/") and base:
                candidate = base + endpoint
                if candidate not in check_urls:
                    check_urls.append(candidate)
        check_urls = check_urls[:40]
        step += 1
        log(f"{step}/{total_steps}",
            f"javascript ... {len(js['files'])} file(s) -> {len(js['endpoints'])} endpoint(s), "
            f"{len(js['secrets'])} secret-shaped string(s)", args.quiet)

    if args.params:
        targets = list(check_urls)
        for row in (dirs or []):
            if row["status"] == 200:
                targets.append(f"https://{row['host']}{row['path']}")
        targets = list(dict.fromkeys(targets))[:PARAM_MAX_URLS]
        params, param_note = param_scan(targets, min(args.timeout, 3.0), args.threads, args.quiet)
        step += 1
        note = f" ({param_note})" if param_note else ""
        log(f"{step}/{total_steps}",
            f"params ....... {len(targets)} url(s) x {len(PARAM_NAMES)} names -> {len(params)} changed{note}",
            args.quiet)

    exposed = None
    if args.exposed:
        exposed, exposed_note = exposed_scan(
            [h for h in hosts if h.alive and h.status not in (403, 429, 503)], min(args.timeout, 3.0))
        step += 1
        note = f" ({exposed_note})" if exposed_note else ""
        log(f"{step}/{total_steps}",
            f"exposed ...... {len(EXPOSED_PATHS)} path(s) -> {len(exposed)} confirmed{note}", args.quiet)

    checks = None
    if args.checks:
        base_urls = list(check_urls)[:12]
        checks, check_note, pair_count = run_checks(base_urls, params or [],
                                                    min(args.timeout, CHECK_TIMEOUT), args.threads)
        step += 1
        note = f" ({check_note})" if check_note else ""
        log(f"{step}/{total_steps}",
            f"checks ....... {pair_count} url/param pair(s) -> {len(checks)} finding(s){note}", args.quiet)

    nuclei_result = {"ran": False, "installed": False, "version": "", "findings": []}
    if args.nuclei:
        live_urls = [f"{h.scheme or 'https'}://{h.name}/" for h in hosts if h.alive]
        findings, note, version = run_nuclei(live_urls, args.nuclei_timeout)
        nuclei_result = {
            "ran": True,
            "installed": bool(version) or "not installed" not in note,
            "version": version,
            "findings": findings,
        }
        step += 1
        log(f"{step}/{total_steps}", f"nuclei ....... {note}", args.quiet)

    ranked = rank_results(exposed, checks, dirs, params) if args.ctf else []

    print_summary(domain, hosts, ports, time.time() - started, nuclei_result, dirs, params,
                  exposed, checks, ranked, wayback, js)
    payload = {
        "target": domain,
        "tool": {"name": "reconkit", "version": VERSION},
        "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "ports_tested": ports,
        "hosts": [asdict(h) for h in hosts],
        "dirs": dirs or [],
        "params": params or [],
        "exposed": exposed or [],
        "checks": checks or [],
        "ranked": ranked,
        "wayback": wayback,
        "js": js,
        "nuclei": nuclei_result,
    }
    if not args.no_report:
        payload["report"] = write_reports(payload)
        log("out", f"report written to {payload['report']['html']}", args.quiet)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        log("out", f"json written to {args.json_out}", args.quiet)
    return 0


if __name__ == "__main__":
    sys.exit(main())
