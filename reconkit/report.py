"""reconkit.report - part of the reconkit package."""
import os
import re
import time
import urllib.parse

from .util import human_size

CHECK_ORDER = {"flag": 0, "lfi": 1, "sqli": 2, "xss": 3, "open-redirect": 4, "login-form": 5}

def rank_results(exposed, checks, params, dirs, takeover=None):
    """Order what was found by how likely it is to be the thing worth reading first."""
    ranked = []
    for row in takeover or []:
        ranked.append({"kind": "takeover", "weight": -1,
                       "label": f"{row['host']} -> {row['cname']}",
                       "detail": f"{row['service']}: {row['signature']}"})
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

def _changes_lines(changes):
    """The CHANGES section: only what is new since the baseline."""
    if not changes:
        return []
    since = changes.get("since") or "the previous run"
    if not changes.get("total"):
        return [f"no change since {since}"]
    lines = []
    for key, label in (("new_hosts", "new host"), ("new_ports", "new open port"),
                       ("new_paths", "new path"), ("new_findings", "new finding"),
                       ("gone_hosts", "host no longer alive")):
        for item in changes.get(key) or []:
            lines.append(f"{label}: {item}")
    return lines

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
    takeover = payload.get("takeover")
    changes = payload.get("changes") or {}

    takeover_rows = "".join(
        f"<tr><td>{_h(r['host'])}</td><td>{_h(r['cname'])}</td><td>{_h(r['service'])}</td>"
        f"<td>{_h(r['signature'])}</td></tr>" for r in (takeover or [])) \
        or "<tr><td colspan=4>none</td></tr>"
    takeover_block = ""
    if takeover is not None:
        takeover_block = ("<h2>Subdomain takeover</h2><table><tr><th>Subdomain</th><th>CNAME</th>"
                          "<th>Service</th><th>Signature</th></tr>" + takeover_rows + "</table>")

    changes_block = ""
    if changes:
        changes_block = ("<h2>Changes since the last run</h2>"
                         f"<p class=note>Baseline from {_h(changes.get('since') or 'the previous run')}.</p><ul>"
                         + "".join(f"<li>{_h(line)}</li>" for line in _changes_lines(changes))
                         + "</ul>")

    scope = payload.get("scope")
    scope_block = ""
    if scope:
        blocked = scope.get("out_of_scope") or []
        blocked_rows = "".join(
            f"<tr><td>{_h(row['host'])}</td><td>{_h(row['reason'])}</td></tr>"
            for row in blocked) or "<tr><td colspan=2>none</td></tr>"
        named = scope.get("named_targets") or []
        named_note = ""
        if named:
            named_note = (
                "<h2>Named in the scope file and scanned</h2>"
                "<p class=note>An entry that names one host is also a target, even when "
                "enumeration from the domain never turned it up.</p><ul>"
                + "".join(f"<li><code>{_h(host)}</code></li>" for host in named) + "</ul>")
        scope_block = (
            "<h2>Scope</h2>"
            f"<p class=note>{_h(scope['file'])}: {len(scope['rules'])} entr(y/ies), "
            f"{len(scope.get('in_scope') or [])} host(s) in scope. A host is in scope only when "
            "an entry covers it; a bare domain does not cover its subdomains.</p><ul>"
            + "".join(f"<li><code>{_h(rule)}</code></li>" for rule in scope["rules"])
            + "</ul>" + named_note
            + "<h2>Out of scope - never contacted</h2>"
              "<table><tr><th>Host</th><th>Why it was blocked</th></tr>"
            + blocked_rows + "</table>")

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
{changes_block}
{scope_block}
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
{takeover_block}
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
          f"- Nuclei: {nuclei_line}", ""]
    if payload.get("analysis"):
        md += [f"- Ranked shortlist: {payload['analysis'].get('markdown') or 'see the analysis file'}",
               ""]
    if changes:
        md += ["## Changes since the last run", ""]
        md += [f"- {line}" for line in _changes_lines(changes)]
        md += [""]
    if scope:
        md += ["## Scope", "",
               f"From {scope['file']}: {len(scope['rules'])} entr(y/ies), "
               f"{len(scope.get('in_scope') or [])} host(s) in scope. A host is in scope only "
               "when an entry covers it; a bare domain does not cover its subdomains.", ""]
        md += [f"- `{rule}`" for rule in scope["rules"]]
        named = scope.get("named_targets") or []
        if named:
            md += ["", "## Named in the scope file and scanned", "",
                   "An entry that names one host is also a target, even when enumeration from "
                   "the domain never turned it up.", ""]
            md += [f"- `{host}`" for host in named]
        md += ["", "## Out of scope - never contacted", "",
               "| Host | Why it was blocked |", "| --- | --- |"]
        md += [f"| {row['host']} | {row['reason']} |" for row in scope.get("out_of_scope") or []] \
            or ["| none | |"]
        md += [""]
    md += ["## Hosts", "",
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
    if takeover is not None:
        md += ["", "## Subdomain takeover", "", "| Subdomain | CNAME | Service | Signature |",
               "| --- | --- | --- | --- |"]
        md += [f"| {r['host']} | {r['cname']} | {r['service']} | {r['signature']} |" for r in takeover] \
            or ["| none | | | |"]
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

def print_summary(domain, hosts, ports, elapsed, nuclei=None, dirs=None, params=None,
                  exposed=None, checks=None, ranked=None, wayback=None, js=None,
                  takeover=None, changes=None, scope=None, analysis=None):
    width = max([len(h.name) for h in hosts] + [12])
    tech_width = 28
    print()
    print(f"reconkit - {domain} - {len(hosts)} host(s) - {elapsed:.1f}s")
    if changes:
        print()
        print("CHANGES SINCE THE LAST RUN")
        print("-" * (width + 20))
        for line in _changes_lines(changes):
            print(line)
    if scope:
        blocked = scope.get("out_of_scope") or []
        print()
        print(f"SCOPE ({scope['file']}, {len(scope['rules'])} entr(y/ies))")
        print("-" * (width + 20))
        for rule in scope["rules"]:
            print(f"  {rule}")
        print(f"in scope: {len(scope.get('in_scope') or [])} host(s); blocked: {len(blocked)} "
              "host(s) - no request was sent to them")
        named = scope.get("named_targets") or []
        if named:
            print(f"named in the scope file and scanned: {len(named)} host(s) - "
                  + ", ".join(named[:4]) + (" ..." if len(named) > 4 else ""))
        for row in blocked[:15]:
            print(f"  {row['host']:<{width}}  {row['reason']}")
        if len(blocked) > 15:
            print(f"  ... and {len(blocked) - 15} more in the report")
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
    if takeover is not None:
        print()
        print("SUBDOMAIN TAKEOVER")
        print("-" * (width + 44))
        if takeover:
            for row in takeover:
                print(f"{row['host']:<{width}}  {row['cname']}  "
                      f"({row['service']}: {row['signature']})")
        else:
            print("none - no subdomain pointed at a service that answers as unclaimed")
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

    if analysis is not None:
        from .analyze import summary_lines

        print()
        print(f"ANALYSIS ({analysis['shown']} of {analysis['total']} lead(s) on "
              f"{len(analysis['hosts'])} host(s))")
        print("-" * min(100, width + 46))
        for line in summary_lines(analysis):
            print(line)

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
