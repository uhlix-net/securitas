"""What removing a target changes. Only the future: compliance checks and scan results already stored are kept, so
past reports and history graphs still show what was found at the time.
"""
from sqlalchemy import delete

from .db import ComplianceException, CveException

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


def delete_exceptions(s, platform, host):
    """Delete a host's server exceptions, so a host added again under the same name does not inherit them.
    Baseline exceptions apply to every host and stay. Returns how many were deleted."""
    n = s.execute(delete(ComplianceException).where(ComplianceException.platform == platform,
                                                    ComplianceException.scope == "server",
                                                    ComplianceException.host == host)).rowcount
    # the host's accepted CVEs go too (a CVE exception is always for one system)
    return n + s.execute(delete(CveException).where(CveException.platform == platform, CveException.system == host)).rowcount
