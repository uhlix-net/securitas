"""Remove a target's data when the target is removed: its compliance checks, its server exceptions, and its share of
every stored vulnerability result (so the history graphs, past reports and the current report no longer count it).
"""
import logging

from sqlalchemy import delete, select

from . import report
from .db import ComplianceException, ComplianceResult, PlatformResult, ResultStats, Target, get_setting, set_setting

log = logging.getLogger("securitas.purge")
HOST_PLATFORMS = ("linux", "windows")        # platforms whose systems are targets
NOT_SCANNED = ("Scan failed", "Not compared")


def _num(v):
    return v if isinstance(v, int) else 0


def strip_hosts(section, hosts, rows_key):
    """A copy of a raw platform (rows_key 'findings') or a ranked report section ('cves') without these hosts:
    their server rows, warnings and the CVEs only they had; the totals are counted again."""
    out = dict(section)
    systems = [x for x in section.get("systems") or [] if x.get("name") not in hosts]
    rows = []
    for f in section.get(rows_key) or []:
        had = f.get("systems") or []
        left = [h for h in had if h not in hosts]
        if left or not had:
            rows.append({**f, "systems": left})
    out["systems"], out[rows_key] = systems, rows
    out["warnings"] = [w for w in section.get("warnings") or []
                       if not any(" host %s could not be scanned" % h in w or " host %s: " % h in w for h in hosts)]
    good = [x for x in systems if x.get("status") not in NOT_SCANNED]
    totals = dict(section.get("totals") or {})
    for name, value in (("Servers scanned", len(good)),
                        ("Distinct CVEs", len(rows)),
                        ("Critical (worst server)", max([_num(x.get("critical")) for x in good] or [0])),
                        ("Pending security notices", sum(_num(x.get("notices")) for x in good)),
                        ("In CISA KEV", sum(1 for r in rows if r.get("kev")))):
        if name in totals:
            totals[name] = value
    out["totals"] = totals
    if "system_count" in out:
        out["system_count"] = len(systems)
    if "failed" in out:
        out["failed"] = len(systems) - len(good)
    return out


def _strip_result(s, r, hosts):
    """Take the hosts out of one stored result. A result that covered only them is deleted. True if changed."""
    systems = (r.raw or {}).get("systems") or []
    if not any(x.get("name") in hosts for x in systems):
        return False
    if all(x.get("name") in hosts for x in systems):
        s.delete(r)                       # its ResultStats row goes with it (ON DELETE CASCADE)
        return True
    stats = s.get(ResultStats, r.id)
    raw = strip_hosts(r.raw, hosts, "findings")
    rep = strip_hosts(r.report, hosts, "cves") if r.report else r.report
    if r.status in ("partial", "failed") and r.raw.get("failed"):
        if not raw.get("failed"):
            r.status, r.error = "done", ""
        else:
            r.status = "partial" if raw["failed"] < len(raw["systems"]) else "failed"
            r.error = "; ".join(raw["warnings"])[:2000]
    r.raw, r.report = raw, rep
    if stats is not None:
        stats.status = r.status
        for k, v in report.result_stats(raw, rep).items():
            setattr(stats, k, v)
    return True


def purge_hosts(s, platform, hosts):
    """Delete everything kept for these hosts of a platform. Baseline exceptions apply to every host and stay.
    Returns (compliance checks, vulnerability results, server exceptions)."""
    hosts = set(hosts)
    if platform not in HOST_PLATFORMS or not hosts:
        return 0, 0, 0
    checks = s.execute(delete(ComplianceResult).where(ComplianceResult.platform == platform,
                                                      ComplianceResult.host.in_(hosts))).rowcount
    exceptions = s.execute(delete(ComplianceException).where(ComplianceException.platform == platform,
                                                             ComplianceException.scope == "server",
                                                             ComplianceException.host.in_(hosts))).rowcount
    changed = 0
    for rid in s.scalars(select(PlatformResult.id).where(PlatformResult.platform == platform)).all():
        r = s.get(PlatformResult, rid)
        if _strip_result(s, r, hosts):
            changed += 1
            s.flush()
    return checks, changed, exceptions


def orphans(s):
    """{platform: hosts with stored statistics but no target} (targets removed before 0.6.1-rc.4)."""
    out = {}
    for p in HOST_PLATFORMS:
        known = set(s.scalars(select(Target.host).where(Target.platform == p)).all())
        seen = set(s.scalars(select(ComplianceResult.host).where(ComplianceResult.platform == p).distinct()).all())
        for rid in s.scalars(select(PlatformResult.id).where(PlatformResult.platform == p)).all():
            raw = s.scalar(select(PlatformResult.raw).where(PlatformResult.id == rid)) or {}
            seen |= {x.get("name") for x in raw.get("systems") or [] if x.get("name")}
        if seen - known:
            out[p] = seen - known
    return out


def purge_orphans(db):
    """Once, at the first start with this code: remove the statistics of targets removed earlier."""
    with db.Session() as s, s.begin():
        if get_setting(s, "purged_removed_targets"):
            return
        # no targets at all would mean "everything is an orphan": leave the data alone
        if s.scalar(select(Target.id).limit(1)) is not None:
            for platform, hosts in orphans(s).items():
                checks, results, exceptions = purge_hosts(s, platform, hosts)
                log.info("removed statistics of %s targets that no longer exist (%s): %d compliance checks, "
                         "%d scan results updated, %d server exceptions", platform, ", ".join(sorted(hosts)), checks,
                         results, exceptions)
        set_setting(s, "purged_removed_targets", True)
