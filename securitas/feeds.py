"""Feeds: CISA KEV, EPSS, Microsoft security release data, Alpine's security database and release list, and
NVD severities.

Each download is cached in the data directory. If a download fails, the last good copy is used
and the report says the data is stale. If there is no copy at all, the report is built without
that feed and says so.
"""
import csv
import gzip
import io
import json
import logging
import os
import re
import time
import urllib.request

from . import __version__

log = logging.getLogger(__name__)
UA = f"securitas/{__version__} (+https://github.com/uhlix-net/securitas)"


def _fetch(url, path, max_age):
    """Return (path or None, fresh: bool)."""
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age:
        return path, True
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
        if not data:
            raise ValueError("empty response")
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        return path, True
    except Exception as e:  # network, HTTP or disk error: fall back to the cached copy
        log.warning("download failed for %s: %s", url, e)
        return (path if os.path.exists(path) else None), False


def kev(cfg, warnings):
    """Known Exploited Vulnerabilities: {cveID: entry}, plus a description of the source."""
    path, fresh = _fetch(cfg.kev_url, os.path.join(cfg.data_dir, "kev.json"), cfg.kev_max_age)
    if not path:
        warnings.append("The CISA KEV catalog could not be downloaded, so known-exploited CVEs are not marked.")
        return {}, "CISA KEV catalog unavailable"
    try:
        doc = json.load(open(path))
        entries = {v["cveID"]: v for v in doc.get("vulnerabilities", []) if v.get("cveID")}
    except Exception as e:
        warnings.append(f"The CISA KEV catalog could not be read ({e}).")
        return {}, "CISA KEV catalog unreadable"
    if not fresh:
        warnings.append("The CISA KEV catalog could not be refreshed; the last downloaded copy is used.")
    return entries, "CISA KEV catalog %s (%d entries)" % (doc.get("catalogVersion", "?"), len(entries))


_epss_cache = {"key": None, "scores": {}, "date": "?"}


def epss(cfg, wanted, warnings):
    """EPSS scores: {cve: score} (all CVEs when `wanted` is None), plus a description of the source.
    The parsed file is kept in memory until a newer copy is downloaded."""
    path, fresh = _fetch(cfg.epss_url, os.path.join(cfg.data_dir, "epss.csv.gz"), cfg.epss_max_age)
    if not path:
        warnings.append("EPSS scores could not be downloaded, so CVEs are ranked by CISA KEV only.")
        return {}, "EPSS scores unavailable"
    key = (path, os.path.getmtime(path))
    if _epss_cache["key"] != key:
        scores, score_date = {}, "?"
        try:
            raw = open(path, "rb").read()
            text = gzip.decompress(raw).decode() if raw[:2] == b"\x1f\x8b" else raw.decode()
            lines = io.StringIO(text)
            first = lines.readline()
            if first.startswith("#"):
                for part in first[1:].strip().split(","):
                    k, _, v = part.partition(":")
                    if k == "score_date":
                        score_date = v[:10]
            else:
                lines.seek(0)
            for row in csv.DictReader(lines):
                c = row.get("cve")
                if c:
                    scores[c] = float(row.get("epss") or 0)
        except Exception as e:
            warnings.append(f"EPSS scores could not be read ({e}).")
            return {}, "EPSS scores unreadable"
        _epss_cache.update(key=key, scores=scores, date=score_date)
    if not fresh:
        warnings.append("EPSS scores could not be refreshed; the last downloaded copy is used.")
    allscores = _epss_cache["scores"]
    scores = allscores if wanted is None else {c: allscores[c] for c in wanted if c in allscores}
    return scores, "EPSS scores of %s" % _epss_cache["date"]


# ---------------------------------------------------------------- Microsoft security release data (MSRC CVRF)

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def month_key(doc_id):
    """'2026-Nov' -> (2026, 11); None for ids that are not monthly releases."""
    p = doc_id.split("-")
    if len(p) == 2 and p[0].isdigit() and p[1] in MONTHS:
        return int(p[0]), MONTHS.index(p[1]) + 1
    return None


def _get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.load(r)


def _reduce_cvrf(doc):
    """Keep only what the Windows comparison needs: product names, and per CVE the title,
    fixed builds per product and severity per product."""
    products = {}
    for p in ((doc.get("ProductTree") or {}).get("FullProductName") or []):
        if p.get("ProductID"):
            products[p["ProductID"]] = p.get("Value", "")
    vulns = {}
    for v in doc.get("Vulnerability") or []:
        cve = v.get("CVE")
        if not cve:
            continue
        fixes = {}
        for r in v.get("Remediations") or []:
            fb = r.get("FixedBuild")
            if not fb:
                continue
            for pid in r.get("ProductID") or []:
                fixes.setdefault(pid, []).append(fb)
        if not fixes:
            continue
        sev = {}
        for t in v.get("Threats") or []:
            if t.get("Type") == 3:
                for pid in t.get("ProductID") or []:
                    sev[pid] = (t.get("Description") or {}).get("Value", "")
        vulns[cve] = {"title": (v.get("Title") or {}).get("Value", ""), "fixes": fixes, "severity": sev}
    return {"products": products, "vulns": vulns}


def msrc_months(cfg, since, warnings, log_fn=None):
    """Reduced monthly MSRC releases from month `since` ((year, month)) to now: [(id, reduced doc)].
    Each month is cached in the data directory; the newest two months are re-read daily, older ones weekly."""
    d = os.path.join(cfg.data_dir, "msrc")
    os.makedirs(d, exist_ok=True)
    base = cfg.msrc_url.rstrip("/")
    try:
        index = _get_json(base + "/updates")
        ids = sorted({u["ID"] for u in index.get("value", []) if month_key(u.get("ID", "")) and month_key(u["ID"]) >= since},
                     key=month_key)
    except Exception as e:
        log.warning("MSRC index download failed: %s", e)
        ids = sorted({f[:-5] for f in os.listdir(d) if f.endswith(".json") and month_key(f[:-5]) and month_key(f[:-5]) >= since},
                     key=month_key)
        warnings.append("Microsoft security release data could not be downloaded; cached months are used.")
    out = []
    recent = set(ids[-2:])
    for i in ids:
        path = os.path.join(d, i + ".json")
        max_age = 86400 if i in recent else 7 * 86400
        if not (os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age):
            try:
                if log_fn:
                    log_fn("MSRC: downloading %s" % i)
                red = _reduce_cvrf(_get_json(base + "/cvrf/" + i))
                tmp = path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(red, f)
                os.replace(tmp, path)
            except Exception as e:
                log.warning("MSRC %s download failed: %s", i, e)
                if not os.path.exists(path):
                    warnings.append("Microsoft security release data for %s could not be downloaded." % i)
                    continue
        try:
            out.append((i, json.load(open(path))))
        except Exception as e:
            warnings.append("Microsoft security release data for %s could not be read (%s)." % (i, e))
    return out


# ---------------------------------------------------------------- Alpine Linux (secdb, release dates) and NVD severity

def alpine_branch(release):
    """'3.21.0' -> 'v3.21'; development releases ('3.23_alpha20251004', '3.23.0_rc1') -> 'edge'."""
    m = re.match(r"^(\d+)\.(\d+)(?:\.\d+)?$", (release or "").strip())
    return "v%s.%s" % m.groups() if m else "edge"


_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def alpine_secdb(cfg, branch, warnings):
    """Alpine's security database for one branch (main + community): {source package: [(fixed version, [CVE])]}.
    Entries fixed in version '0' (the package was never affected) are left out; only CVE IDs are kept."""
    out = {}
    for repo in ("main", "community"):
        url = "%s/%s/%s.json" % (cfg.alpine_secdb_url.rstrip("/"), branch, repo)
        path, fresh = _fetch(url, os.path.join(cfg.data_dir, "alpine-secdb-%s-%s.json" % (branch, repo)), cfg.alpine_max_age)
        if not path:
            warnings.append("The Alpine security database for %s/%s could not be downloaded." % (branch, repo))
            continue
        if not fresh:
            warnings.append("The Alpine security database for %s/%s could not be refreshed; the last copy is used."
                            % (branch, repo))
        try:
            doc = json.load(open(path))
        except Exception as e:
            warnings.append("The Alpine security database for %s/%s could not be read (%s)." % (branch, repo, e))
            continue
        for p in doc.get("packages") or []:
            pkg = p.get("pkg") or {}
            fixes = []
            for ver, ids in (pkg.get("secfixes") or {}).items():
                cves = sorted({c for i in ids or [] for c in _CVE_RE.findall(str(i))})
                if ver != "0" and cves:
                    fixes.append((ver, cves))
            if pkg.get("name") and fixes:
                out.setdefault(pkg["name"], []).extend(fixes)
    return out


def alpine_eol(cfg, warnings):
    """{'v3.21': '2026-11-01', ...}: end of support per Alpine branch (empty if the list is unavailable)."""
    path, _ = _fetch(cfg.alpine_releases_url, os.path.join(cfg.data_dir, "alpine-releases.json"), cfg.alpine_max_age)
    if not path:
        warnings.append("Alpine's release list could not be downloaded, so end-of-support dates are not shown.")
        return {}
    try:
        doc = json.load(open(path))
        return {b["rel_branch"]: b.get("eol_date", "") for b in doc.get("release_branches", []) if b.get("rel_branch")}
    except Exception as e:
        warnings.append("Alpine's release list could not be read (%s)." % e)
        return {}


_SEV_FIELDS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")


def _nvd_severity(item):
    """Base severity of an NVD 2.0 CVE item: the primary (NVD) score first, newest CVSS version first."""
    metrics = (item.get("cve") or {}).get("metrics") or {}
    for f in _SEV_FIELDS:
        ms = metrics.get(f) or []
        ms = sorted(ms, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        for m in ms:
            sev = (m.get("cvssData") or {}).get("baseSeverity") or m.get("baseSeverity")
            if sev:
                return sev.upper()
    return ""


def nvd_severity(cfg, cves, warnings, log_fn=None):
    """{cve: 'CRITICAL'|'HIGH'|'MEDIUM'|'LOW'|''} from the NVD API, one request per CVE, cached in the data directory
    (re-read after nvd_max_age). NVD allows 5 requests per 30 s without an API key and 50 with one, so lookups pause
    between requests and stop after nvd_budget seconds; the rest stay unrated until a later scan fills them in."""
    d = os.path.join(cfg.data_dir, "nvd")
    os.makedirs(d, exist_ok=True)
    out, todo = {}, []
    for c in sorted(set(cves)):
        path = os.path.join(d, c + ".json")
        if os.path.exists(path):
            try:
                out[c] = json.load(open(path)).get("severity", "")
            except Exception:
                pass
            # unrated CVEs (NVD often scores them days after publication) are asked again after a day
            max_age = cfg.nvd_max_age if out.get(c) else 86400
            if c in out and time.time() - os.path.getmtime(path) < max_age:
                continue
        todo.append(c)
    if not todo:
        return out
    pause = 0.7 if cfg.nvd_api_key else 6.5
    start, done, failed = time.time(), 0, 0
    for c in todo:
        if time.time() - start >= cfg.nvd_budget:
            break
        headers = {"User-Agent": UA, "Accept": "application/json"}
        if cfg.nvd_api_key:
            headers["apiKey"] = cfg.nvd_api_key
        try:
            req = urllib.request.Request("%s?cveId=%s" % (cfg.nvd_url, c), headers=headers)
            with urllib.request.urlopen(req, timeout=60) as r:
                doc = json.load(r)
            items = doc.get("vulnerabilities") or []
            sev = _nvd_severity(items[0]) if items else ""
            tmp = os.path.join(d, c + ".json.tmp")
            with open(tmp, "w") as f:
                json.dump({"severity": sev}, f)
            os.replace(tmp, os.path.join(d, c + ".json"))
            out[c] = sev
            done += 1
        except Exception as e:
            failed += 1
            log.warning("NVD lookup failed for %s: %s", c, e)
            if failed >= 5 and not done:
                break
        time.sleep(pause)
    left = len([c for c in todo if c not in out])
    if log_fn:
        log_fn("NVD: %d severities looked up, %d cached, %d left for later" % (done, len(out) - done, left))
    if left:
        warnings.append("Severity of %d CVEs is not known yet (NVD lookups are rate-limited%s); later scans fill them in."
                        % (left, "" if cfg.nvd_api_key else "; an NVD API key speeds this up"))
    return out
