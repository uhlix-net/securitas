"""Render the report model to HTML (inside the web app, or standalone for the PDF) and the PDF with WeasyPrint."""
import html
import re
import urllib.parse

from .report import FILTER_KEYS as LEVEL_KEYS, FILTER_LEVELS as LEVELS, is_priority, sev_level

e = lambda s: html.escape(str(s), quote=True)


def pdf_name(model, platform=""):
    tag = ("-scan-%s" % re.sub(r"\D", "", model["label"])) if model.get("label") else ""
    return "securitas-report-%s%s%s.pdf" % (model["date"], ("-" + platform) if platform else "", tag)


def one_platform(model, pid):
    """The model with only platform `pid` (None when the report has no such platform)."""
    ps = [p for p in model.get("platforms", []) if p["id"] == pid]
    return dict(model, platforms=ps) if ps else None


def _sev(s):
    cls = "".join(ch for ch in s.lower() if ch.isalpha()) or "unknown"
    return '<span class="sev sev-%s">%s</span>' % (cls, e(s))


def _kev(r):
    if not r["kev"]:
        return '<span class="muted">No</span>'
    out = '<span class="kev">KEV</span> <span class="date">%s</span>' % e(r["kev"])
    if r["ransomware"]:
        out += '<br><span class="ransom">ransomware use</span>'
    return out


def _epss(v):
    cls = "hi" if v >= 0.5 else "mid" if v >= 0.1 else "lo"
    return '<span class="epss-%s">%.2f</span>' % (cls, v)


def _link(cve):
    if cve.startswith("CVE-"):
        return '<a href="https://nvd.nist.gov/vuln/detail/%s" rel="noreferrer">%s</a>' % (e(cve), e(cve))
    return '<a href="https://osv.dev/vulnerability/%s" rel="noreferrer">%s</a>' % (e(cve), e(cve))


def _cell(value, typ):
    if typ in ("num", "hot"):
        try:
            n = int(value)
            return '<td class="n%s">%s</td>' % (" hot" if typ == "hot" and n else "", format(n, ","))
        except (TypeError, ValueError):
            return '<td class="n">%s</td>' % e(value if value is not None else "")
    cls = {"mono": "mono", "date": "date"}.get(typ, "")
    return '<td%s>%s</td>' % (' class="%s"' % cls if cls else "", e(value if value is not None else ""))


def _systems(p, view=None):
    cols = p["system_columns"]
    if not cols or not p["systems"]:
        return ""
    hosts = host_filter(p, view or {})
    systems = p["systems"] if hosts is None else [x for x in p["systems"] if x.get("name") in hosts]
    caption = p["systems_caption"] + ("" if hosts is None else " (%d of %d, filtered by OS)" % (len(systems), len(p["systems"])))
    chosen = cluster_filter(p, view or {})
    if chosen is not None:
        systems = [x for x in systems if x.get("cluster") in chosen]
        caption = "%s (%d of %d, filtered by cluster)" % (p["systems_caption"], len(systems), len(p["systems"]))
    head = "".join('<th%s>%s</th>' % (' class="n"' if c.get("type") in ("num", "hot") else "", e(c.get("label", c["key"]))) for c in cols)
    rows = "\n".join("<tr>%s</tr>" % "".join(_cell(s.get(c["key"], ""), c.get("type", "text")) for c in cols) for s in systems)
    if not rows:
        return '<h3>%s</h3><p class="muted">No server matches the OS filter.</p>' % e(caption)
    return '<h3>%s</h3><div class="scroll"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
        e(caption), head, rows)


# ---------------------------------------------------------------- report view: severity filter and paging

PAGE_SIZE = 200
PDF_MAX_ROWS = 500      # per platform: WeasyPrint needs ~250 MB per 1,000 rows and the chart's memory limit is 1 GiB


# Platforms whose servers can be filtered by OS and OS version on the report
OS_FILTER_PLATFORMS = ("linux", "windows")


def os_release(os_name):
    """'Rocky Linux 9.9' -> ('Rocky Linux', 'Rocky Linux 9'); 'Alpine Linux 3.21.0 (out of support ...)' ->
    ('Alpine Linux', 'Alpine Linux 3.21'): Alpine's releases are major.minor branches, others go by major version.
    ('', '') when the OS is unknown."""
    name = re.sub(r"\s*\(.*\)\s*$", "", os_name or "").strip()
    m = re.match(r"^(.*?)\s+(\d+)(?:\.(\d+))?", name)
    if not m:
        return (name, name)
    family = m.group(1)
    ver = "%s.%s" % (m.group(2), m.group(3) or "0") if family.lower().startswith("alpine") else m.group(2)
    return family, "%s %s" % (family, ver)


def os_choices(model):
    """{platform: (families, releases)} found on the servers of the platforms that can be filtered by OS."""
    out = {}
    for p in model.get("platforms", []):
        if p["id"] in OS_FILTER_PLATFORMS and p.get("systems"):
            rel = sorted({os_release(x.get("os", "")) for x in p["systems"] if x.get("os")})
            out[p["id"]] = (sorted({f for f, _ in rel if f}), [r for _, r in rel if r])
    return out


def host_filter(p, view):
    """The servers of platform p that the OS filters keep, or None when no OS filter applies to it."""
    if p.get("id") not in OS_FILTER_PLATFORMS or not (view.get("os") or view.get("osver")):
        return None
    keep = set()
    for x in p.get("systems", []):
        fam, rel = os_release(x.get("os", ""))
        if (not view.get("os") or fam in view["os"]) and (not view.get("osver") or rel in view["osver"]):
            keep.add(x.get("name"))
    return keep


def cluster_choices(model):
    """The cluster names in the Kubernetes section, when there is more than one."""
    names = {x.get("cluster") for p in model.get("platforms", []) if p["id"] == "kubernetes" for x in p.get("systems", [])}
    names.discard(None)
    return sorted(names) if len(names) > 1 else []


def cluster_filter(p, view):
    """The chosen clusters, or None when no cluster filter applies to platform p."""
    return set(view["cluster"]) if p.get("id") == "kubernetes" and view.get("cluster") else None


def parse_view(params):
    """The report filter from the query string. `params` is a mapping with getlist (Starlette QueryParams) or a dict.
    sev=critical&sev=high (no sev, or none valid: every level); priority=1: priority CVEs only; p_<platform>=n: page;
    os=<OS name> and osver=<OS name and major version>: only the servers with that OS / version (Linux and Windows)."""
    get = params.getlist if hasattr(params, "getlist") else (lambda k: params.get(k, []) if isinstance(params.get(k), list)
                                                             else [params[k]] if k in params else [])
    levels = [k for k in LEVEL_KEYS if k in set(get("sev"))] or list(LEVEL_KEYS)
    pages = {}
    for k in (params.keys() if hasattr(params, "keys") else []):
        if k.startswith("p_"):
            try:
                pages[k[2:]] = max(1, int(get(k)[0]))
            except (ValueError, IndexError):
                pass
    clean = lambda vals: sorted({v.strip()[:80] for v in vals if v and v.strip()})
    show = (get("show") or [""])[0]
    return {"levels": levels, "priority_only": (get("priority") or [""])[0] == "1", "pages": pages,
            "os": clean(get("os")), "osver": clean(get("osver")), "cluster": clean(get("cluster")), "show": show if show in SHOWS else ""}


def default_view():
    return {"levels": list(LEVEL_KEYS), "priority_only": False, "pages": {}, "os": [], "osver": [], "cluster": [], "show": ""}


def view_query(view, pages=None):
    """Query string that reproduces the filter (and the given pages), '' for the default view."""
    q = []
    if view.get("show"):
        q.append(("show", view["show"]))
    if set(view["levels"]) != set(LEVEL_KEYS):
        q += [("sev", k) for k in view["levels"]]
    if view["priority_only"]:
        q.append(("priority", "1"))
    q += [("os", v) for v in view.get("os", [])] + [("osver", v) for v in view.get("osver", [])]
    q += [("cluster", v) for v in view.get("cluster", [])]
    q += [("p_" + k, str(v)) for k, v in sorted((pages or {}).items()) if v > 1]
    return urllib.parse.urlencode(q)


# What the home page's numbers open: one cross-platform list of exactly the items that were counted
SHOWS = {"priority": "priority CVEs", "kev": "known exploited CVEs (CISA KEV)",
         "critical": "critical priority CVEs", "systems": "systems scanned"}


def _show_match(show, r):
    if show == "priority":
        return is_priority(r)
    if show == "kev":
        return bool(r.get("kev"))
    if show == "critical":      # the Critical number counts the priority CVEs rated critical
        return is_priority(r) and str(r.get("severity", "")).lower() == "critical"
    return True


def focus_model(model, view):
    """The model reduced to the platforms that have something to show for view['show'] (the model itself without one)."""
    show = (view or {}).get("show")
    if show not in SHOWS:
        return model
    keep = [p for p in model["platforms"] if (p.get("systems") if show == "systems" else filtered(p, view))]
    return dict(model, platforms=keep)


def view_label(view):
    if view.get("show") in SHOWS:
        return SHOWS[view["show"]] + ", all platforms"
    names = dict(LEVELS)
    lv = "all severity levels" if set(view["levels"]) == set(LEVEL_KEYS) else ", ".join(names[k] for k in view["levels"])
    osf = ", ".join(view.get("osver") or view.get("os") or [])
    return lv + (", priority CVEs only" if view["priority_only"] else "") + ((", OS: " + osf) if osf else "") + (
        (", cluster: " + ", ".join(view["cluster"])) if view.get("cluster") else "")


def filtered(p, view):
    lv = set(view["levels"])
    hosts = host_filter(p, view)
    show = view.get("show")
    if show == "systems":
        return []
    rows = [r for r in p["cves"] if (r.get("level") or sev_level(r.get("severity", ""))) in lv
            and (not view["priority_only"] or is_priority(r)) and _show_match(show, r)]
    chosen = cluster_filter(p, view)
    if chosen is not None:
        # only CVEs found on the chosen clusters, each listing only the images there
        out = []
        for r in rows:
            found = r.get("where") or {c: r.get("systems", []) for c in str(r.get("cluster", "")).split(", ")}
            names = [c for c in found if c in chosen]
            if names:
                out.append(dict(r, cluster=", ".join(sorted(names)), systems=sorted(set().union(*(found[c] for c in names)))))
        return out
    if hosts is None:
        return rows
    # only CVEs on the kept servers, each listing only those servers
    return [dict(r, systems=[x for x in r.get("systems", []) if x in hosts]) for r in rows
            if any(x in hosts for x in r.get("systems", []))]


def filter_form(view, action, model=None):
    """Severity checkboxes, the priority switch and (for Linux) OS and OS version checkboxes built from the servers
    in the report; submitted with GET so the page needs no script."""
    boxes = "".join('<label class="inline"><input type="checkbox" name="sev" value="%s"%s> <span class="sev sev-%s">%s</span></label>' % (
        k, " checked" if k in view["levels"] else "", k if k != "unknown" else "unknown", e(name)) for k, name in LEVELS)
    pri = '<label class="inline"><input type="checkbox" name="priority" value="1"%s> Priority CVEs only (CISA KEV or EPSS threshold)</label>' % (
        " checked" if view["priority_only"] else "")
    osf = ""
    for pid, (fams, rels) in (os_choices(model) if model else {}).items():
        box = lambda name, v, on: '<label class="inline"><input type="checkbox" name="%s" value="%s"%s> %s</label>' % (
            name, e(v), " checked" if on else "", e(v))
        osf += ('<fieldset><legend>OS</legend>%s</fieldset><fieldset><legend>OS version</legend>%s</fieldset>' % (
            "".join(box("os", f, f in view.get("os", [])) for f in fams),
            "".join(box("osver", r, r in view.get("osver", [])) for r in rels)))
    names = cluster_choices(model) if model else []
    if names:
        osf += '<fieldset><legend>Cluster</legend>%s</fieldset>' % "".join(
            '<label class="inline"><input type="checkbox" name="cluster" value="%s"%s> %s</label>' % (
                e(n), " checked" if n in view.get("cluster", []) else "", e(n)) for n in names)
    return ('<form class="filters noprint" method="get" action="%s"><fieldset><legend>Show severity</legend>%s</fieldset>'
            '<fieldset><legend>Ranking</legend>%s</fieldset>%s<div class="fbtn"><button class="btn primary" type="submit">Apply</button> '
            '<a class="btn" href="%s">Reset</a></div></form>' % (e(action), boxes, pri, osf, e(action)))


def _pager(p, view, page, pages):
    if pages <= 1:
        return ""
    def link(n, text):
        q = view_query(view, {**view["pages"], p["id"]: n})
        return '<a class="btn small" href="?%s#%s">%s</a>' % (e(q), e(p["id"]), text)
    out = [link(page - 1, "&larr; Previous") if page > 1 else ""]
    out.append('<span class="muted">Page %d of %d</span>' % (page, pages))
    out.append(link(page + 1, "Next &rarr;") if page < pages else "")
    return '<div class="pager noprint">%s</div>' % "".join(out)


def _status(r):
    if r.get("level") == "accepted":
        return '<span class="badge b-accepted">Accepted</span>'
    return e(r["status"])


EXC_SCOPE = "SERVER EXCEPTION"


def _systems_cell(p, r, view):
    """The systems a CVE is on. One that has an exception shows Accepted with its reason. On the web page an admin
    also gets, under Exceptions, a form per system like the compliance rules have: No exception / SERVER EXCEPTION
    and a reason (view["exc"] = {"csrf", "back"} is set by that page only, so the PDF has no forms)."""
    acc = {x["system"]: x for x in r.get("accepted", [])}
    lines = []
    for x in r["systems"]:
        a = acc.get(x)
        lines.append(e(x) + ((' <span class="badge b-accepted" title="%s">Accepted</span> <span class="small">%s%s</span>' % (
            e(a["reason"]), e(a["reason"]), (" (" + e(a["by"]) + ")") if a.get("by") else "")) if a else ""))
    out = "<br>".join(lines)
    exc = (view or {}).get("exc")
    if not exc:
        return out
    forms = []
    for x in r["systems"]:
        a = acc.get(x)
        forms.append(
            '<form method="post" action="/report/%s/exception" class="excform"><input type="hidden" name="csrf" value="%s">'
            '<input type="hidden" name="cve" value="%s"><input type="hidden" name="system" value="%s"><input type="hidden" name="back" value="%s">'
            '<span class="mono small">%s</span> <select name="scope" aria-label="Exception for %s on %s"><option value="">No exception</option>'
            '<option value="server"%s>%s</option></select> <input type="text" name="reason" maxlength="2000" value="%s" placeholder="Reason" '
            'aria-label="Reason for the exception to %s on %s"> <button class="btn">Save</button></form>' % (
                e(p["id"]), e(exc["csrf"]), e(r["cve"]), e(x), e(exc["back"]), e(x), e(r["cve"]), e(x),
                " selected" if a else "", EXC_SCOPE, e(a["reason"]) if a else "", e(r["cve"]), e(x)))
    return out + '<details class="excdet noprint"><summary>Exceptions</summary>%s</details>' % "".join(forms)


def _cves(p, view=None, paged=False):
    view = view or default_view()
    rows_all = filtered(p, view)
    npri = sum(1 for r in p["cves"] if is_priority(r))
    nkev = sum(1 for r in rows_all if r["kev"])
    shown = "%s shown of %s" % (format(len(rows_all), ","), format(len(p["cves"]), ","))
    title = '<h3>CVEs <span class="count">%s &middot; %s priority &middot; %s known exploited</span></h3>' % (
        shown, format(npri, ","), format(nkev, ","))
    if not rows_all:
        if not p["cves"]:
            return title + '<p class="muted">No CVEs were found on this platform.</p>'
        return title + '<p class="muted">No CVE on this platform matches the filter (%s).</p>' % e(view_label(view))
    page, pages = 1, 1
    rows_page = rows_all
    cut = ""
    if not paged and len(rows_all) > PDF_MAX_ROWS:
        rows_page = rows_all[:PDF_MAX_ROWS]
        cut = ('<p class="cut">The first %s of %s matching CVEs are listed, in ranking order. Narrow the severity filter '
               'for a complete list.</p>' % (format(PDF_MAX_ROWS, ","), format(len(rows_all), ",")))
    if paged:
        pages = (len(rows_all) + PAGE_SIZE - 1) // PAGE_SIZE
        page = min(view["pages"].get(p["id"], 1), pages)
        rows_page = rows_all[(page - 1) * PAGE_SIZE:page * PAGE_SIZE]
    cl = p["id"] == "kubernetes"    # Kubernetes lists the cluster a CVE was found on, first
    head = ("<th>Cluster</th>" if cl else "") + "".join("<th>%s</th>" % e(h) for h in
                   ["CVE", "Description", "Severity", "Known exploited", "EPSS", p["affected_label"], "Component", "Fix", "Status"])
    rows = []
    for r in rows_page:
        pri = ' <span class="pri" title="Priority: in CISA KEV or at or above the EPSS threshold">priority</span>' if (
            is_priority(r) and not r["kev"]) else ""
        rows.append('<tr%s>%s<td class="mono nowrap">%s%s</td><td>%s</td><td>%s</td><td class="nowrap">%s</td><td class="n">%s</td>'
                    '<td class="mono small aff">%s</td><td class="small">%s</td><td class="small">%s</td><td class="small">%s</td></tr>' % (
                        (' class="iskev"' if r["kev"] else "") + ' id="c-%s"' % e(r["cve"]),
                        '<td class="nowrap">%s</td>' % e(r.get("cluster") or "-") if cl else "", _link(r["cve"]), pri,
                        e(r["title"]) or '<span class="muted">No description</span>', _sev(r["severity"]), _kev(r),
                        _epss(r["epss"]), _systems_cell(p, r, view), e(r["component"]), e(r["fix"]), _status(r)))
    pager = _pager(p, view, page, pages)
    return title + cut + pager + '<div class="scroll"><table class="cves"><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
        head, "\n".join(rows)) + pager


def _section(p, view=None, paged=False):
    totals = "".join('<div class="stat"><div class="v">%s</div><div class="k">%s</div></div>' % (
        format(v, ",") if isinstance(v, int) else e(v), e(k)) for k, v in p["totals"].items())
    scanned = (' <span class="scanned">Scanned %s</span>' % e(p["scanned"])) if p.get("scanned") else ""
    st = p.get("status", "")
    badge = (' <span class="badge b-%s">%s</span>' % (st, STATUS_BADGE[st]) if st in ("failed", "partial", "off") else "")
    fail = '<div class="fail"><p>%s</p></div>' % e(p["failure"]) if p.get("failure") else ""
    warn = ""
    if p.get("warnings"):
        warn = '<div class="warn">%s</div>' % "".join("<p>%s</p>" % e(w) for w in p["warnings"])
    if p.get("no_results"):
        return '<section id="%s"><h2>%s%s%s</h2>%s%s<p class="muted">No results: nothing from this platform is included in the report.</p></section>' % (
            e(p["id"]), e(p["title"]), badge, scanned, fail, warn)
    return '<section id="%s"><h2>%s%s%s</h2><p class="sub">%s</p>%s%s<div class="stats">%s</div>%s%s</section>' % (
        e(p["id"]), e(p["title"]), badge, scanned, e(p["subtitle"]), fail, warn, totals,
        "" if view and view.get("show") in ("priority", "kev", "critical") else _systems(p, view),
        "" if view and view.get("show") == "systems" else _cves(p, view, paged))


STATUS_BADGE = {"done": "OK", "failed": "Scan failed", "partial": "Partial scan", "off": "Turned off"}


def platform_nav(model, view=None, base="#", current=None):
    """Platform links with their CVE counts: anchors in one page (base '#'), or one page per platform
    (base '/report/'; `current` is highlighted)."""
    view = view or default_view()
    return "".join('<a href="%s%s"%s>%s <span>%s</span></a>' % (
        e(base), e(p["id"]), ' class="on" aria-current="page"' if p["id"] == current else "", e(p["title"]),
        ("off" if p.get("turned_off") else "failed") if p.get("no_results")
        else "%s%s" % (format(len(p["systems"]) if view.get("show") == "systems" else len(filtered(p, view)), ","),
                       " !" if p.get("failure") else "")) for p in model["platforms"])


def summary_table(model, link_base="#"):
    """Per-platform status and counts (the Summary page's table), shown first in the report and the PDF.
    link_base: where a platform name links to, + its id ('#' in the PDF, '/report/' on the web overview)."""
    from .report import summary
    rows = summary(model)
    if not rows:
        return ""
    n = lambda v: format(v, ",")
    body = []
    for r in rows:
        st = r["status"] if r["status"] in STATUS_BADGE else "done"
        when = e(r["scanned"]) + ((" (#%d)" % r["scan_id"]) if r.get("scan_id") else "")
        cells = ('<td class="muted" colspan="5">No results</td>' if r["no_results"] else
                 '<td class="n">%s</td><td class="n">%s</td><td class="n%s">%s</td><td class="n%s">%s</td><td class="n">%s</td>' % (
                     n(r["systems"]), n(r["priority"]), " hot" if r["kev"] else "", n(r["kev"]),
                     " hot" if r["critical"] else "", n(r["critical"]), n(r["high"])))
        body.append('<tr><td><a href="%s%s"><strong>%s</strong></a></td><td><span class="badge b-%s">%s</span></td>'
                    '<td class="date">%s</td>%s</tr>' % (e(link_base), e(r["id"]), e(r["title"]), st, STATUS_BADGE[st], when, cells))
        if r["failure"]:
            body.append('<tr class="failrow"><td colspan="8">%s</td></tr>' % e(r["failure"]))
    foot = ""
    if len(rows) > 1:
        t = lambda k: n(sum(r[k] for r in rows))
        foot = ('<tfoot><tr><th colspan="3">Total</th><th class="n">%s</th><th class="n">%s</th><th class="n">%s</th>'
                '<th class="n">%s</th><th class="n">%s</th></tr></tfoot>' % (t("systems"), t("priority"), t("kev"), t("critical"), t("high")))
    return ('<section class="summary"><h2>Summary</h2><div class="scroll"><table class="summary"><thead><tr><th>Platform</th>'
            '<th>Status</th><th>Last scanned</th><th class="n">Systems</th><th class="n">Priority CVEs</th>'
            '<th class="n">Known exploited</th><th class="n">Critical</th><th class="n">High</th></tr></thead><tbody>%s</tbody>%s'
            '</table></div></section>' % ("\n".join(body), foot))


def report_body(model, view=None, paged=False, summary=True, platform_sections=True, link_base="#"):
    """Metadata box, one section per platform and the reading notes. `view`: the severity filter (default: every
    CVE); `paged`: split long CVE tables into pages (the web page; the PDF lists every matching row)."""
    view = view or default_view()
    warn = ""
    if model["warnings"]:
        warn = '<div class="warn">%s</div>' % "".join("<p>%s</p>" % e(w) for w in model["warnings"])
    src = model["sources"]
    sources = ", ".join(x for x in (src.get("kev", ""), src.get("epss", "")) if x)
    heading = "Vulnerability report" + (" &middot; %s" % e(model["label"]) if model.get("label") else "")
    if not model["platforms"]:
        sections = ('<section><h2>No results yet</h2><p class="sub">No scan has finished yet. '
                    'Operators and admins can start one on the Scans page; scheduled scans run on their own.</p></section>')
    else:
        sections = ((summary_table(model, link_base) if summary else "") + "\n" +
                    ("\n".join(_section(p, view, paged) for p in model["platforms"]) if platform_sections else ""))
    kev_on, epss_on = model.get("kev_on", True), model.get("epss_on", True)
    if kev_on and epss_on:
        rule = ("A CVE is a priority when it is in the CISA Known Exploited Vulnerabilities (KEV) catalog, or its EPSS score "
                "(probability of exploitation in the next 30 days) is %.2f or higher. Priority CVEs are listed first, known-exploited ones at the top." % model["epss_min"])
    elif kev_on:
        rule = "A CVE is a priority when it is in the CISA Known Exploited Vulnerabilities (KEV) catalog. EPSS is turned off."
    elif epss_on:
        rule = ("A CVE is a priority when its EPSS score (probability of exploitation in the next 30 days) is %.2f or higher. "
                "The CISA KEV catalog is turned off." % model["epss_min"])
    else:
        rule = "CISA KEV and EPSS are both turned off, so every CVE is listed, unranked."
    return """%(warn)s
<div class="meta"><h1>%(heading)s</h1>
<p><strong>Generated:</strong> %(generated)s</p>
<p><strong>Sources:</strong> %(sources)s</p>
<p><strong>What is listed:</strong> each platform has a table of its systems and a table of its CVEs. %(rule)s</p>
<p><strong>Showing:</strong> %(showing)s.</p></div>
%(sections)s
<div class="meta"><h1>How to read this report</h1><ul class="notes">
<li>Counts are what the scanners report for the installed packages. Whether a CVE can actually be exploited on a given system was not analysed.</li>
<li>KEV marks CVEs that CISA has seen exploited in the wild. EPSS is a probability, not proof: rank by KEV first.</li>
<li>Generated by Securitas, https://github.com/uhlix-net/securitas</li>
</ul></div>""" % dict(warn=warn, heading=heading, generated=e(model["generated"]), sources=e(sources) or "none",
                     rule=e(rule), sections=sections, showing=e(view_label(view)))


# Colour tokens. Light is the default; dark follows the system setting unless the viewer picked a theme
# (data-theme on <html>). The PDF always uses the light tokens.
TOKENS_LIGHT = """--bg:#f4f6fa;--card:#fff;--ink:#111827;--muted:#5b6475;--line:#e3e7ee;--head:#f7f9fc;--accent:#1d4ed8;--accent-ink:#fff;
--crit:#a4161a;--crit-bg:#fde8e8;--imp:#9a4a00;--imp-bg:#fdebd3;--mod:#6b5900;--mod-bg:#fbf3c4;--low:#3d5a80;--low-bg:#e3ecf7;--kevrow:#fff6f5;
--warn-bg:#fff7e0;--warn-line:#ecd083;--acc-ink:#6b4f00;--acc-bg:#fff3c4;--ok:#1d6b3a;--ok-bg:#e1f3e7;--input:#fff"""
TOKENS_DARK = """--bg:#0e1218;--card:#171d27;--ink:#e6e9ee;--muted:#9aa5b4;--line:#29323f;--head:#1d2531;
--accent:#8ab4ff;--accent-ink:#0b1a33;--crit:#ff9a9a;--crit-bg:#4a1c1f;--imp:#ffc27a;--imp-bg:#47300f;--mod:#ead77a;--mod-bg:#3d3611;
--low:#a9c4e6;--low-bg:#1f2f44;--kevrow:#2a1d20;--warn-bg:#352d10;--warn-line:#6e5b1f;--acc-ink:#f2d466;--acc-bg:#3a3010;--ok:#8fd8a8;--ok-bg:#16301f;--input:#10151d"""

CSS_REPORT = """
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,"DejaVu Sans",Arial,sans-serif}
a{color:var(--accent)}
.brand{font-size:18px;font-weight:700}.brand small{font-weight:400;color:var(--muted);font-size:13px;margin-left:8px}
main{max-width:1500px;margin:0 auto;padding:20px 16px}
.meta,section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin-bottom:20px}
.meta h1{font-size:20px;margin:0 0 6px}.meta p{margin:4px 0;color:var(--muted)}.meta strong{color:var(--ink)}
.warn{background:var(--warn-bg);border:1px solid var(--warn-line);border-radius:8px;padding:10px 16px;margin-bottom:20px}
.warn p{margin:3px 0}
.fail{background:var(--crit-bg);border:1px solid var(--crit);color:var(--crit);border-radius:8px;padding:10px 16px;margin-bottom:16px;font-weight:600}
.fail p{margin:3px 0}
h2 .badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap;vertical-align:middle}
h2 .b-failed{color:var(--crit);background:var(--crit-bg)}h2 .b-partial{color:var(--imp);background:var(--imp-bg)}
h2 .b-off,table.summary .b-off{color:var(--muted);background:var(--head)}
table.summary .badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
table.summary .b-done{color:var(--ok);background:var(--ok-bg)}table.summary .b-partial{color:var(--imp);background:var(--imp-bg)}
table.summary .b-failed{color:var(--crit);background:var(--crit-bg)}th.n{text-align:right}
tr.failrow td{color:var(--crit);background:var(--crit-bg);font-size:12.5px;border-top:0}
h2{font-size:20px;margin:0}.sub{color:var(--muted);margin:2px 0 14px}
h2 .scanned{font-size:13px;font-weight:400;color:var(--muted);margin-left:10px}
h3{font-size:13px;margin:20px 0 8px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
h3 .count{text-transform:none;letter-spacing:0;font-weight:400;margin-left:8px}
.stats{display:flex;flex-wrap:wrap}.stat{border:1px solid var(--line);border-radius:6px;padding:8px 14px;min-width:150px;margin:0 10px 10px 0}
.stat .v{font-size:22px;font-weight:700}.stat .k{color:var(--muted);font-size:12px}
.scroll{border:1px solid var(--line);border-radius:6px}
table{border-collapse:collapse;width:100%}
th,td{padding:7px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}
th{background:var(--head);font-size:12px;white-space:nowrap}
tbody tr:last-child td{border-bottom:0}
td.n{text-align:right;white-space:nowrap}td.hot{color:var(--crit);font-weight:700}
.mono{font-family:ui-monospace,SFMono-Regular,Consolas,"DejaVu Sans Mono",monospace;font-size:12.5px}
td.aff{min-width:170px}
.small{font-size:12.5px}.nowrap{white-space:nowrap}.muted{color:var(--muted)}.date{white-space:nowrap}
tr.iskev td{background:var(--kevrow)}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.sev-critical{color:var(--crit);background:var(--crit-bg)}.sev-important,.sev-high{color:var(--imp);background:var(--imp-bg)}
.sev-accepted{color:var(--ink);background:var(--card);border:1px solid var(--line)}.sev-moderate,.sev-medium{color:var(--mod);background:var(--mod-bg)}.sev-low,.sev-unknown,.sev-none{color:var(--low);background:var(--low-bg)}
.kev{display:inline-block;background:var(--crit);color:#fff;font-weight:700;font-size:11px;padding:1px 6px;border-radius:3px}
.ransom{color:var(--crit);font-size:11.5px;font-weight:600}
.epss-hi{color:var(--crit);font-weight:700}.epss-mid{color:var(--imp);font-weight:600}.epss-lo{color:var(--muted)}
.notes{color:var(--muted);font-size:13px;margin:0;padding-left:20px}.notes li{margin:4px 0}
.cut{background:var(--warn-bg);border:1px solid var(--warn-line);border-radius:6px;padding:6px 10px;margin:0 0 8px}
.pri{display:inline-block;margin-left:6px;font-family:system-ui,sans-serif;font-size:10.5px;font-weight:700;padding:0 5px;border-radius:3px;color:var(--accent);border:1px solid var(--accent)}
"""

CSS_PRINT = """
@page{size:%(paper)s landscape;margin:10mm;@bottom-right{content:"Page " counter(page) " of " counter(pages);font-size:8px;color:#555}
@bottom-left{content:"%(footer)s";font-size:8px;color:#555}}
:root{--bg:#fff;--card:#fff;--ink:#000;--muted:#444;--line:#bbb;--head:#eee;--accent:#000}
body{font-size:9.5px}.top{border:0;padding:0 0 6px}
main{padding:0;max-width:none}.meta,section{border:0;padding:0;margin-bottom:14px}
section{page-break-before:always}section.summary{page-break-before:avoid}.scroll{border:0}table{border:1px solid var(--line)}
th,td{padding:3px 5px}th{font-size:8.5px}.mono,.small{font-size:8.5px}.sev,.kev,.ransom{font-size:8px}
tr{page-break-inside:avoid}thead{display:table-header-group}h3{page-break-after:avoid}
a{color:inherit;text-decoration:none}.stat{padding:4px 10px;min-width:110px}.stat .v{font-size:15px}
"""

CSS_APP = """
:root{--side:#0f1b2d;--side-ink:#b7c3d6;--side-hi:#1c2c46;--radius:10px;--shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.05)}
body{-webkit-font-smoothing:antialiased}
a{text-underline-offset:2px}
.ico{width:18px;height:18px;flex:none;vertical-align:-4px}

/* ---- shell: sidebar and page */
.side{position:fixed;inset:0 auto 0 0;width:236px;background:var(--side);color:var(--side-ink);display:flex;flex-direction:column;padding:18px 12px 14px;overflow-y:auto;z-index:5}
.side .brand{display:flex;gap:10px;align-items:center;color:#fff;text-decoration:none;font-size:17px;line-height:1.2;padding:0 6px 18px}
.side .brand small{display:block;margin:2px 0 0;color:var(--side-ink);font-size:11px}
.logo{display:grid;place-items:center;width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,#3b82f6,#1d4ed8);color:#fff;flex:none}
.logo .ico{width:21px;height:21px}
.menu{display:flex;flex-direction:column;gap:2px}
.menu a,.who,.signout{display:flex;align-items:center;gap:11px;padding:9px 10px;border-radius:8px;color:var(--side-ink);text-decoration:none;font-weight:500}
.menu a:hover,.who:hover,.signout:hover{background:var(--side-hi);color:#fff}
.menu a.on{background:var(--side-hi);color:#fff;font-weight:600;box-shadow:inset 3px 0 0 #3b82f6}
.foot{margin-top:auto;padding-top:14px;border-top:1px solid var(--side-hi);display:flex;flex-direction:column;gap:6px}
.themes{display:grid;grid-template-columns:repeat(3,1fr);background:rgba(255,255,255,.06);border-radius:8px;padding:3px;margin-bottom:4px}
.themes button{border:0;background:none;color:var(--side-ink);border-radius:6px;padding:5px 0;cursor:pointer;display:grid;place-items:center}
.themes button span{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.themes button.on{background:#2b4166;color:#fff}.themes .ico{width:16px;height:16px}
.who strong{display:block;color:#fff;font-size:13.5px}.who small{display:block;font-size:11.5px}
.signout{width:100%;border:0;background:none;font:inherit;font-weight:500;cursor:pointer}
body.app main{margin:0 0 0 236px;max-width:1560px;width:auto;padding:24px 32px 40px}
.pagehead{margin-bottom:14px}.pagehead h1{font-size:23px;line-height:1.25;margin:0;letter-spacing:-.015em}
@media (max-width:900px){
.side{position:static;width:auto;padding:12px}.side .brand{padding-bottom:10px}
.menu{flex-direction:row;flex-wrap:wrap}.menu a.on{box-shadow:none}
.foot{flex-direction:row;flex-wrap:wrap;align-items:center;margin-top:10px;padding-top:10px}.themes{margin:0;width:110px}.signout{width:auto}
body.app main{margin:0;padding:16px}}

/* ---- tabs */
.subnav{display:flex;gap:2px;flex-wrap:wrap;margin-bottom:20px;border-bottom:1px solid var(--line)}
.subnav a{text-decoration:none;color:var(--muted);padding:8px 14px 10px;font-weight:600;font-size:13.5px;border-bottom:2px solid transparent;margin-bottom:-1px}
.subnav a:hover{color:var(--ink);border-bottom-color:var(--line)}
.subnav a.on{color:var(--accent);border-bottom-color:var(--accent)}
nav.tabs2{margin-top:-8px}
.subbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:16px}
.nav{display:flex;gap:6px;flex-wrap:wrap}
.nav a{text-decoration:none;color:var(--ink);padding:6px 12px;border-radius:999px;font-weight:600;font-size:13px;border:1px solid var(--line);background:var(--card)}
.nav a:hover,.nav a.on{border-color:var(--accent);color:var(--accent)}.nav a span{font-weight:400;color:var(--muted)}

/* ---- cards and headings */
.meta,section{border-radius:var(--radius);box-shadow:var(--shadow);padding:20px 22px}
section{scroll-margin-top:16px}
h2{font-size:16px;line-height:1.35;letter-spacing:-.005em}
section>h2:first-child,section>form>h2:first-of-type{margin-bottom:4px}
.sub{font-size:13.5px;max-width:105ch}
h3{font-size:11.5px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px}
.card{display:flex;gap:14px;border:1px solid var(--line);border-radius:var(--radius);padding:16px;text-decoration:none;color:var(--ink);background:var(--card)}
.card:hover{border-color:var(--accent);box-shadow:var(--shadow)}
.card h3{margin:0 0 4px;font-size:14.5px;text-transform:none;letter-spacing:0;color:var(--ink)}.card p{margin:0;color:var(--muted);font-size:13px}
.tile{display:grid;place-items:center;width:38px;height:38px;border-radius:9px;background:var(--low-bg);color:var(--accent);flex:none}
.tile .ico{width:20px;height:20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin-bottom:20px}
.stat{display:flex;align-items:center;gap:14px;margin:0;padding:16px 18px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);text-decoration:none;color:inherit}
a.stat:hover{border-color:var(--accent)}
.stat .v{font-size:26px;line-height:1.15;letter-spacing:-.02em}.stat .k{font-size:12.5px}
.stat .v.hot{color:var(--crit)}.stat.alert .tile{background:var(--crit-bg);color:var(--crit)}
section .stats{margin-bottom:0}section .stat{box-shadow:none}

/* ---- tables */
.scroll{overflow-x:auto;border-radius:8px}
th,td{padding:10px 12px}
th{background:var(--head);color:var(--muted);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.045em}
tbody th,tfoot th,tfoot td{text-transform:none;letter-spacing:0;font-size:13.5px;color:var(--ink)}
table.summary th{white-space:normal;vertical-align:bottom}table.summary th,table.summary td{padding-left:10px;padding-right:10px}
tbody tr:hover>td{background:var(--head)}tbody tr.iskev:hover>td{background:var(--kevrow)}tbody tr.failrow:hover>td{background:var(--crit-bg)}
td.n{font-variant-numeric:tabular-nums}
.mono{overflow-wrap:anywhere}
td.aff{min-width:200px}td.aff,td.aff .mono,td.aff.mono{overflow-wrap:break-word}
section>h2+.scroll,section>h2+p.muted,section>h2+form{margin-top:12px}
table.summary td a strong{font-size:14px}table.summary td a{text-decoration:none}table.summary td a:hover{text-decoration:underline}
table.targets{table-layout:fixed;min-width:880px}table.targets td{vertical-align:middle}table.targets input[type=text]{width:100%}
table.targets col.c-host{width:23%}table.targets col.c-role{width:24%}table.targets col.c-on{width:8%}
table.targets col.c-key{width:14%}table.targets col.c-save{width:11%}table.targets col.c-del{width:20%}
table.rep{table-layout:fixed;min-width:900px}table.rep col.c-sys{width:16%}table.rep col.c-role{width:11%}table.rep col.c-os{width:15%}
table.rep col.c-bench{width:15%}table.rep col.c-n{width:6.4%}table.rep col.c-last{width:11%}table.rep td{overflow-wrap:anywhere}
table.rep th{white-space:normal}
table.kv th{text-align:left;width:120px;vertical-align:top;white-space:nowrap}
td form{display:inline}td .row{gap:8px;align-items:center;flex-wrap:nowrap}td .row>div{min-width:0}

/* ---- forms: one control height everywhere */
form{margin:0}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;min-height:36px;border:1px solid var(--line);background:var(--card);color:var(--ink);padding:6px 14px;border-radius:8px;font:inherit;font-size:13.5px;font-weight:600;cursor:pointer;text-decoration:none;white-space:nowrap;box-shadow:var(--shadow)}
.btn:hover{background:var(--head);border-color:var(--muted)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}.btn.primary:hover{filter:brightness(1.1)}
.btn.danger{color:var(--crit)}.btn.danger:hover{border-color:var(--crit);background:var(--crit-bg)}
.btn.small{min-height:30px;padding:3px 10px;font-size:12.5px;border-radius:7px}
.btn .ico{width:16px;height:16px}.btn.small .ico{width:14px;height:14px}
.export{margin-left:auto;display:inline-flex;align-items:center;gap:7px;min-height:36px;background:var(--accent);color:var(--accent-ink);text-decoration:none;font-weight:600;font-size:13.5px;padding:6px 14px;border-radius:8px;white-space:nowrap}
.export:hover{filter:brightness(1.1)}
.pdfpop{position:fixed;inset:0;background:rgba(0,0,0,.5);display:flex;align-items:center;justify-content:center;z-index:50}
.pdfbox{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:12px;padding:22px 26px;width:min(420px,90vw);box-shadow:0 12px 40px rgba(0,0,0,.35)}
.pdfbox h3{margin:0 0 6px;font-size:16px}.pdfbox p{margin:0 0 14px;color:var(--muted);font-size:13.5px}
.pdfbar{height:10px;border-radius:5px;background:var(--line);overflow:hidden;margin-bottom:16px}
.pdffill{height:100%;width:0;background:var(--accent);border-radius:5px;transition:width .15s}
.pdfbar.busy .pdffill{width:35%;animation:pdfslide 1.1s ease-in-out infinite alternate}
.pdfbar.err .pdffill{background:var(--crit)}
@keyframes pdfslide{from{margin-left:0}to{margin-left:65%}}
@media (prefers-reduced-motion:reduce){.pdfbar.busy .pdffill{animation:none;width:100%;opacity:.5}}
input[type=text],input[type=password],input[type=email],input[type=number],select,textarea{font:inherit;font-size:13.5px;color:var(--ink);background:var(--input);border:1px solid var(--line);border-radius:8px;padding:6px 10px;max-width:100%;min-height:36px}
input:hover,select:hover,textarea:hover{border-color:var(--muted)}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:.7}
input:disabled,textarea:disabled,select:disabled{opacity:.55;cursor:not-allowed}
input[type=checkbox],input[type=radio]{width:16px;height:16px;accent-color:var(--accent);margin:0;vertical-align:-3px}
input[type=file]{font:inherit;font-size:13px;border:1px dashed var(--line);border-radius:8px;padding:6px 8px;background:var(--head);max-width:100%}
input[type=file]::file-selector-button{font:inherit;font-size:12.5px;font-weight:600;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:6px;padding:3px 10px;margin-right:10px;cursor:pointer}
textarea{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
input:focus-visible,select:focus-visible,textarea:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.side a:focus-visible,.side button:focus-visible{outline-color:#8ab4ff}
label{display:block;font-weight:600;font-size:13px;margin:10px 0 5px}label.inline{display:inline-flex;align-items:center;gap:7px;font-weight:400;font-size:13.5px;margin:4px 14px 4px 0}
.hint{color:var(--muted);font-size:12.5px;margin:6px 0 0}
.row{display:flex;gap:14px;flex-wrap:wrap;align-items:flex-end}.row>div{min-width:160px}
.row>div>label{margin-top:4px}.row>label.inline{margin:0;min-height:36px}
.form-grid{display:grid;grid-template-columns:minmax(180px,240px) minmax(0,640px);gap:10px 20px;align-items:center}.form-grid input[type=text],.form-grid input[type=password],.form-grid select,.form-grid textarea{width:100%}
.form-grid .lbl{font-weight:600;margin:0}.form-grid .meta2{grid-column:2;margin-top:-6px}@media (max-width:700px){.form-grid{grid-template-columns:1fr}.form-grid .meta2{grid-column:1}}
fieldset.days,.certform fieldset{border:0;padding:0;margin:12px 0}fieldset.days legend,.certform legend{font-size:13px;font-weight:600;margin-bottom:4px;padding:0}
fieldset.days label{margin-right:14px}.certform textarea{width:100%;box-sizing:border-box}
form.filters{display:flex;gap:10px 24px;flex-wrap:wrap;align-items:flex-end;background:var(--head);border:1px solid var(--line);border-radius:var(--radius);padding:10px 16px;margin-bottom:16px}
main>form.filters{background:var(--card);box-shadow:var(--shadow)}
form.filters fieldset{border:0;margin:0;padding:0}form.filters legend{font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.045em;color:var(--muted);padding:0;margin-bottom:2px}
form.filters .fbtn{margin-left:auto;display:flex;gap:8px;align-self:center}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden;vertical-align:middle}
.seg button{border:0;border-right:1px solid var(--line);background:var(--card);color:var(--ink);padding:5px 10px;font:inherit;font-size:12.5px;cursor:pointer}
.seg button:last-child{border-right:0}.seg button.on{background:var(--accent);color:var(--accent-ink);font-weight:600}
.excform{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:6px}
.excform select,.excform input[type=text]{font-size:12.5px;padding:3px 8px;min-height:30px}.excform input[type=text]{flex:1;min-width:180px}
.excnote{font-size:12.5px;margin-top:4px}
details.excdet{margin-top:6px}details.excdet summary{cursor:pointer;color:var(--accent);font-size:12.5px}
.sched h2 .sw-on{font-size:13px;margin-left:14px}.sched-row{margin-top:8px}

/* ---- messages and badges */
.flash{display:flex;gap:10px;align-items:flex-start;border-radius:var(--radius);padding:11px 16px;margin-bottom:16px;border:1px solid var(--line)}
.flash.ok{background:var(--ok-bg);border-color:var(--ok);color:var(--ok)}.flash.err{background:var(--crit-bg);border-color:var(--crit);color:var(--crit)}
.warn,.fail{border-radius:var(--radius)}.warn{border-left-width:4px}.fail{border-left-width:4px}
.badge,h2 .badge,table.summary .badge{display:inline-flex;align-items:center;gap:5px;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap;line-height:1.5}
.badge:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}.b-role:before{display:none}
.b-done{color:var(--ok);background:var(--ok-bg)}.b-partial{color:var(--imp);background:var(--imp-bg)}
.b-failed{color:var(--crit);background:var(--crit-bg)}.b-queued,.b-running{color:var(--low);background:var(--low-bg)}
.b-role{color:var(--low);background:var(--low-bg)}.b-off{color:var(--muted);background:var(--head);box-shadow:inset 0 0 0 1px var(--line)}
.b-accepted{color:var(--acc-ink);background:var(--acc-bg);border:1px solid var(--cr-accepted)}
td.acc{color:var(--acc-ink);font-weight:700}
.src{font-size:11.5px;font-weight:600;padding:1px 7px;border-radius:9px;background:var(--head);color:var(--muted);white-space:nowrap}.src.ui{background:var(--low-bg);color:var(--low)}
.yes{color:var(--ok)}
pre.log,details.script pre{background:var(--head);border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-size:12px;overflow-x:auto;white-space:pre-wrap}
pre.log{max-height:480px;overflow-y:auto}
.pager{display:flex;gap:8px;margin:12px 0 0;align-items:center}

/* ---- sign-in */
body.anon{background:radial-gradient(1200px 600px at 50% -10%,#1e3a66,#0f1b2d 60%);min-height:100vh}
.login{max-width:400px;margin:9vh auto 0}
.login .brand{display:flex;flex-direction:column;align-items:center;gap:12px;color:#fff;margin-bottom:22px;font-size:24px}
.login .brand .logo{width:52px;height:52px;border-radius:14px}.login .logo .ico{width:30px;height:30px}
.login .brand small{margin:-8px 0 0;color:#b7c3d6}
.login section{padding:26px 28px}.login h2{margin-bottom:6px}
.login input[type=text],.login input[type=password]{width:100%;min-height:40px}.login .btn{width:100%;margin-top:16px;min-height:40px}
.login>.hint{color:#8b9ab3;text-align:center}
.or{display:flex;align-items:center;gap:10px;color:var(--muted);margin:18px 0 0;font-size:12.5px}.or:before,.or:after{content:"";flex:1;border-top:1px solid var(--line)}

@media print{.side,.subbar,.noprint{display:none}body.app main{margin:0}}
"""


def app_css():
    from .charts import CSS as CHART_CSS, TOKENS_DARK as CD, TOKENS_LIGHT as CL
    light, dark = TOKENS_LIGHT + ";" + CL, TOKENS_DARK + ";" + CD
    return (":root{%s}\n@media (prefers-color-scheme:dark){:root:not([data-theme=light]){%s}}\n:root[data-theme=dark]{%s}\n"
            ":root{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}"
            "@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark}}\n"
            % (light, dark, dark)) + CSS_REPORT + CSS_APP + CHART_CSS


ICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath fill='%231f4e79' "
        "d='M8 1l6 2v4c0 4-2.6 6.9-6 8-3.4-1.1-6-4-6-8V3z'/%3E%3C/svg%3E")


def pdf_html(model, paper="letter", view=None):
    """Standalone page for WeasyPrint: light colours, no navigation, print layout."""
    title = model["title"]
    sub = "CVE report" + (", " + model["cluster_name"] if model["cluster_name"] else "")
    footer = re.sub(r"[^\w .,:()#/-]", "", title + " CVE report, " + (model.get("label") + ", " if model.get("label") else "")
                    + model["generated"])
    css = ":root{%s}" % TOKENS_LIGHT + CSS_REPORT + CSS_PRINT % dict(paper="A4" if paper.lower() == "a4" else "letter", footer=footer)
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>%(title)s: CVE report</title><style>%(css)s</style></head><body>
<div class="top"><div class="brand">%(title)s<small>%(sub)s</small></div></div>
<main>%(body)s</main></body></html>
""" % dict(title=e(title), css=css, sub=e(sub), body=report_body(model, view))


def render_pdf(html_text):
    from weasyprint import HTML  # imported here so the HTML path and tests work without it
    return HTML(string=html_text, base_url=None).write_pdf()
