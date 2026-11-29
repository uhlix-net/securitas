"""Linux scanner: SSH to each host and find the installed packages that have security fixes.

Read-only: nothing is installed or changed on the host and no root access is needed. The remote script is plain
POSIX sh (some hosts have no bash) and picks the method from the host:
  - RHEL family with dnf (Rocky, Alma, RHEL, Oracle, Fedora): pending security advisories from `dnf updateinfo`.
    With `linux_repos` set, the host's own repositories are ignored and the given ones are used instead (useful
    when hosts point at a mirror that lags behind upstream).
  - Alpine Linux: the installed packages (`apk list --installed`) compared here with Alpine's security database
    (secdb) for the host's release; severities come from the NVD, and a release past its end of support is flagged.
"""
import collections
import concurrent.futures
import datetime
import re
import shlex

from . import apkver, feeds
from .report import worse

SEV_WORDS = ("Critical", "Important", "Moderate", "Low", "Unknown", "None")


def remote_script(repos):
    opts = "--assumeno -q"
    if repos:
        parts = ["--disablerepo=*"]
        for r in repos:
            name, _, url = r.partition("=")
            if not url:
                raise ValueError("linux repo entries must be name=url: %r" % r)
            url = url.replace("{major}", "${MAJ}").replace("{arch}", "${ARCH}")
            parts.append("--repofrompath=%s,%s" % (name.strip(), url.strip()))
            parts.append("--setopt=%s.gpgcheck=0" % name.strip())   # metadata only; nothing is installed
        opts = " ".join(parts) + " " + opts
    # dnf must never read stdin (a GPG prompt would wait forever), hence </dev/null.
    return "\n".join([
        "export LC_ALL=C",
        # Alpine: report the release and the installed packages; they are compared with secdb by Securitas
        "if [ -f /etc/alpine-release ]; then",
        '  echo "##OS Alpine Linux $(cat /etc/alpine-release)"',
        '  echo "##KERNEL $(uname -r)"',
        '  echo "##LASTUPD $(date -r /lib/apk/db/installed +%F 2>/dev/null)"',
        '  echo "##APK"',
        "  apk list --installed 2>/dev/null </dev/null",
        '  echo "##END"',
        "  exit 0",
        "fi",
        'MAJ=$(. /etc/os-release; echo "${VERSION_ID%%.*}"); ARCH=$(uname -m)',
        'echo "##OS $(. /etc/os-release; echo "$NAME $VERSION_ID")"',
        'echo "##KERNEL $(uname -r)"',
        'L=$(rpm -qa --last 2>/dev/null | head -1 | sed -E "s/^\\S+\\s+//"); echo "##LASTUPD $(date -d "$L" +%F 2>/dev/null)"',
        'command -v dnf >/dev/null || { echo "##ERROR dnf not found"; exit 0; }',
        "dnf %s updateinfo </dev/null 2>&1" % opts,
        'echo "##LIST"',
        "dnf %s updateinfo list --security --with-cve </dev/null 2>&1" % opts,
        'echo "##END"',
    ])


def strip_version(nevra):
    """'openssl-libs-1:3.2.2-6.el9_5.x86_64' -> 'openssl-libs'"""
    return re.sub(r"-(\d+:)?\d[^-]*-[^-]+$", "", nevra)


_APK_LINE = re.compile(r"^(\S+)-([^-\s]+-r\d+)\s+\S+\s+\{(\S+)\}")


def parse_apk(listing):
    """`apk list --installed` lines -> {source package (origin): installed version}. Subpackages of one source
    package share its version; the oldest is kept if they ever differ."""
    out = {}
    for line in listing.splitlines():
        m = _APK_LINE.match(line.strip())
        if m:
            _, ver, origin = m.groups()
            if origin not in out or apkver.compare(ver, out[origin]) < 0:
                out[origin] = ver
    return out


def parse(text):
    """Parse the remote script's output. Returns a dict with os, patched, notices, critical, important, cves;
    for Alpine hosts instead alpine (the release) and packages ({source package: version}), compared later."""
    def tag(name):
        m = re.search(r"^##%s (.*)$" % name, text, re.M)
        return m.group(1).strip() if m else ""
    if tag("ERROR"):
        raise RuntimeError(tag("ERROR"))
    if "##END" not in text:
        raise RuntimeError("the scan did not finish: " + text.strip()[-300:])
    if "##APK" in text:
        listing = text.split("##APK", 1)[1].split("##END", 1)[0]
        packages = parse_apk(listing)
        if not packages:
            raise RuntimeError("apk listed no installed packages: " + listing.strip()[:300])
        os_name = tag("OS")
        return {"os": os_name, "kernel": tag("KERNEL"), "patched": tag("LASTUPD"),
                "alpine": os_name.rsplit(" ", 1)[-1], "packages": packages}
    summary, _, listing = text.partition("##LIST")
    num = lambda pat: int(m.group(1)) if (m := re.search(pat, summary)) else 0
    cves = collections.defaultdict(lambda: {"severity": "", "packages": set(), "updates": set()})
    for m in re.finditer(r"^(CVE-\d+-\d+)\s+(\w+)/Sec\.\s+(\S+)", listing, re.M):
        c = cves[m.group(1)]
        c["severity"] = worse(m.group(2), c["severity"]) if c["severity"] else m.group(2)
        c["packages"].add(strip_version(m.group(3)))
        c["updates"].add(m.group(3))
    if re.search(r"^(Error|Failed to download metadata|Curl error)", listing + summary, re.M) and not cves:
        line = next(l for l in (listing + summary).splitlines() if re.match(r"(Error|Failed|Curl)", l))
        raise RuntimeError("dnf: " + line.strip()[:300])
    return {"os": tag("OS"), "kernel": tag("KERNEL"), "patched": tag("LASTUPD"),
            "notices": num(r"(\d+) Security notice"), "critical": num(r"(\d+) Critical Security notice"),
            "important": num(r"(\d+) Important Security notice"), "cves": dict(cves)}


class HostKeyPolicy:
    """Record the host key on first contact; refuse a changed key afterwards."""

    def __init__(self, known, on_new):
        self.known, self.on_new = known, on_new

    def __call__(self):
        import paramiko
        policy = self

        class P(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                line = "%s %s" % (key.get_name(), key.get_base64())
                if policy.known:
                    if line != policy.known:
                        raise paramiko.SSHException("host key for %s changed; an admin must reset it on the Targets page "
                                                    "if the change is expected" % hostname)
                    return
                policy.on_new(line)
        return P()


def load_key(cfg):
    """The private key: pasted text (Settings > Scan credentials) wins over the mounted key file."""
    import io
    import paramiko
    if cfg.ssh_key:
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                return cls.from_private_key(io.StringIO(cfg.ssh_key))
            except (paramiko.SSHException, ValueError):
                continue
        raise RuntimeError("the SSH private key saved in Settings could not be read (unsupported type or passphrase)")
    return paramiko.PKey.from_path(cfg.ssh_key_file)


def connect(cfg, target, record_key):
    import paramiko
    client = paramiko.SSHClient()
    if cfg.ssh_known_hosts:
        client.load_host_keys(cfg.ssh_known_hosts)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(HostKeyPolicy(target["host_key"], lambda k: record_key(target["id"], k))())
    try:
        client.connect(target["host"], port=cfg.ssh_port, username=cfg.ssh_user, pkey=load_key(cfg), timeout=15,
                       banner_timeout=30, auth_timeout=30, allow_agent=False, look_for_keys=False)
    except Exception:
        client.close()
        raise
    return client


def test_host(cfg, target, record_key):
    """Settings > Scan credentials > Test: sign in and report who we are. Changes nothing."""
    client = connect(cfg, target, record_key)
    try:
        _, out, _ = client.exec_command("id -un; . /etc/os-release 2>/dev/null; echo \"$NAME $VERSION_ID\"", timeout=30)
        lines = out.read().decode(errors="replace").strip().splitlines()
        return "signed in as %s on %s" % (lines[0] if lines else "?", lines[1] if len(lines) > 1 else "?")
    finally:
        client.close()


def run_host(cfg, target, record_key):
    client = connect(cfg, target, record_key)
    try:
        cmd = "sh -c %s" % shlex.quote(remote_script(cfg.linux_repos))
        _, out, err = client.exec_command(cmd, timeout=cfg.host_timeout)
        text = out.read().decode(errors="replace")
        return parse(text)
    finally:
        client.close()


def match_alpine(packages, secdb):
    """Installed packages vs Alpine's security database: {cve: {severity, packages, updates}} for every fix newer
    than the installed version (same shape as the dnf results)."""
    cves = collections.defaultdict(lambda: {"severity": "", "packages": set(), "updates": set()})
    for origin, installed in packages.items():
        for fixed, ids in secdb.get(origin, []):
            if apkver.compare(installed, fixed) < 0:
                for c in ids:
                    cves[c]["packages"].add(origin)
                    cves[c]["updates"].add("%s>=%s" % (origin, fixed))
    return dict(cves)


def alpine_results(cfg, results, warnings, log):
    """Turn the Alpine hosts' package lists into findings: secdb per release, NVD severity, end-of-support dates."""
    hosts = {h: r for h, r in results.items() if "alpine" in r}
    if not hosts:
        return
    dbs = {}
    for b in sorted({feeds.alpine_branch(r["alpine"]) for r in hosts.values()}):
        dbs[b] = feeds.alpine_secdb(cfg, b, warnings)
        log("linux: Alpine secdb %s: %d packages with security fixes" % (b, len(dbs[b])))
    eol = feeds.alpine_eol(cfg, warnings)
    today = datetime.date.today().isoformat()
    for h, r in hosts.items():
        b = feeds.alpine_branch(r["alpine"])
        r["cves"] = match_alpine(r["packages"], dbs[b])
        r["notices"] = len({p for v in r["cves"].values() for p in v["packages"]})
        end = eol.get(b, "")
        if end and end <= today:
            r["os"] += " (out of support since %s)" % end
            warnings.append("Linux host %s runs Alpine %s, out of support since %s: Alpine no longer publishes "
                            "security fixes for it, so new vulnerabilities are not listed. Upgrade the release."
                            % (h, r["alpine"], end))
    sev = feeds.nvd_severity(cfg, {c for r in hosts.values() for c in r["cves"]}, warnings, log)
    for r in hosts.values():
        for c, v in r["cves"].items():
            v["severity"] = sev.get(c, "")
        levels = [v["severity"] for v in r["cves"].values()]
        r["critical"] = sum(1 for s in levels if s == "CRITICAL")
        r["important"] = sum(1 for s in levels if s == "HIGH")


def fix_text(updates):
    """'dnf update: <NEVRAs>' for RHEL-family hosts, 'apk upgrade: <package>>=<version>' for Alpine hosts."""
    parts = []
    for label, ups in (("dnf update", [u for u in updates if ">=" not in u]), ("apk upgrade", [u for u in updates if ">=" in u])):
        if ups:
            parts.append(label + ": " + ", ".join(ups[:3])[:120] + (" …" if len(ups) > 3 else ""))
    return "; ".join(parts)


def scan(cfg, targets, log, record_key):
    """targets: [{id, host, label, host_key}]. Returns a raw platform."""
    if not cfg.ssh_user or not (cfg.ssh_key or cfg.ssh_key_file):
        raise RuntimeError("Linux scans need an SSH user and key (Settings > Scan credentials, or the Helm values)")
    results, warnings = {}, []
    with concurrent.futures.ThreadPoolExecutor(max_workers=cfg.host_concurrency) as ex:
        futs = {ex.submit(run_host, cfg, t, record_key): t for t in targets}
        for fut in concurrent.futures.as_completed(futs):
            t = futs[fut]
            try:
                results[t["host"]] = fut.result()
                r = results[t["host"]]
                if "alpine" in r:
                    log("linux: %s: %s, %d packages" % (t["host"], r["os"], len(r["packages"])))
                else:
                    log("linux: %s: %s, %d notices, %d CVEs" % (t["host"], r["os"], r["notices"], len(r["cves"])))
            except Exception as e:
                msg = "%s: %s" % (type(e).__name__, e) if not str(e) else str(e)
                results[t["host"]] = {"error": msg}
                warnings.append("Linux host %s could not be scanned: %s" % (t["host"], msg))
                log("linux: %s: FAILED %s" % (t["host"], msg))
    alpine_results(cfg, {h: r for h, r in results.items() if "error" not in r}, warnings, log)
    systems, findings, all_ids = [], {}, set()
    for t in targets:
        r = results[t["host"]]
        if "error" in r:
            systems.append({"name": t["host"], "role": t["label"], "os": "", "patched": "", "notices": "", "critical": "",
                            "important": "", "cves": "", "status": "Scan failed", "_cves": []})
            continue
        ids = sorted(r["cves"])
        all_ids |= set(ids)
        systems.append({"name": t["host"], "role": t["label"], "os": r["os"], "patched": r["patched"], "notices": r["notices"],
                        "critical": r["critical"], "important": r["important"], "cves": len(ids),
                        "status": "Up to date" if not ids else "Open", "_cves": ids})
        for c, v in r["cves"].items():
            f = findings.setdefault(c, {"cve": c, "title": "", "severity": v["severity"], "systems": set(),
                                        "packages": set(), "updates": set(), "status": "Open"})
            f["severity"] = worse(v["severity"], f["severity"])
            f["systems"].add(t["host"])
            f["packages"] |= v["packages"]
            f["updates"] |= v["updates"]
    rows = []
    for f in findings.values():
        pk = sorted(f.pop("packages"), key=len)
        main = [p for p in pk if not any(p != o and p.startswith(o + "-") for o in pk)] or pk
        up = sorted(f.pop("updates"))
        f["systems"] = sorted(f["systems"])
        f["component"] = ", ".join(main[:3]) + (" …" if len(main) > 3 else "")
        f["fix"] = fix_text(up)
        rows.append(f)
    ok = [s for s in systems if s["status"] != "Scan failed"]
    return {
        "id": "linux", "title": "Linux",
        "subtitle": ("Servers: installed packages compared with the security advisories in their dnf repositories"
                     if not cfg.linux_repos else "Servers: installed packages compared with upstream security advisories")
                    + ("; Alpine hosts with Alpine's security database" if any("alpine" in r for r in results.values()) else ""),
        "totals": {"Servers scanned": len(ok), "Distinct CVEs": len(all_ids),
                   "Pending security notices": sum(s["notices"] for s in ok)},
        "systems_caption": "Servers",
        "system_columns": [{"key": "name", "label": "Server", "type": "mono"}, {"key": "role", "label": "Role", "type": "text"},
                           {"key": "os", "label": "OS", "type": "text"}, {"key": "patched", "label": "Last updated", "type": "date"},
                           {"key": "notices", "label": "Security notices", "type": "num"},
                           {"key": "critical", "label": "Critical", "type": "num"},
                           {"key": "important", "label": "Important", "type": "num"},
                           {"key": "cves", "label": "CVEs", "type": "num"}, {"key": "kev", "label": "In KEV", "type": "hot"},
                           {"key": "priority", "label": "Priority CVEs", "type": "num"},
                           {"key": "status", "label": "Status", "type": "text"}],
        "systems": systems, "affected_label": "Servers", "findings": rows, "warnings": warnings,
        "failed": len(systems) - len(ok),
    }
