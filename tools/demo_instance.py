"""A local Securitas instance filled with made-up data, for screenshots and demos. Nothing here touches a real system.

    pip install -r requirements.txt httpx
    python tools/demo_instance.py --port 8099 --benchmarks RHEL9-CIS-2.4.2.zip Windows-2022-CIS-4.2.0.zip

It builds a SQLite database in a temporary folder with fictional hosts, images and CVE numbers (CVE-2099-nnnn), backdated scans
for the history graphs, and compliance results with random pass/fail. Sign in as `admin` / `demo-password-123` at
http://127.0.0.1:<port>/ . The benchmark zips are the CIS packages from github.com/uhlix-net/securitas-benchmarks
(rule texts only); without them the Compliance pages stay empty.
"""
import argparse
import datetime
import os
import random
import sys
import tempfile
import threading
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("SECURITAS_VERSION", "0.6.2")      # read when securitas is imported, so before the imports below

from securitas import auth, compliance, feeds, report, scan_compliance, scan_k8s, scan_linux, scan_windows  # noqa: E402
from securitas.config import Config  # noqa: E402
from securitas.db import (ApiToken, ComplianceResult, ComplianceScan, PlatformResult, ResultStats, Scan, Target, User,  # noqa: E402
                          select, utcnow)
from securitas.server import build  # noqa: E402

PASSWORD = "demo-password-123"
rnd = random.Random(2099)

LINUX_HOSTS = [("web01", "Web front end", "Rocky Linux 9.6"), ("web02", "Web front end", "Rocky Linux 9.6"),
               ("db01", "Database", "Rocky Linux 9.5"), ("db02", "Database replica", "Rocky Linux 9.5"),
               ("app01", "Application", "Rocky Linux 9.6"), ("app02", "Application", "Rocky Linux 9.4"),
               ("mail01", "Mail relay", "Rocky Linux 9.6"), ("backup01", "Backup", "Rocky Linux 9.3"),
               ("ci01", "CI runner", "Rocky Linux 9.6")]
WINDOWS_HOSTS = [("dc01", "Domain controller", "2022"), ("dc02", "Domain controller", "2022"),
                 ("file01", "File server", "2022"), ("sql01", "SQL Server", "2022"), ("print01", "Print server", "2019")]
PACKAGES = ["openssl", "kernel", "glibc", "curl", "sudo", "openssh", "systemd", "bind", "httpd", "nginx", "python3", "libxml2",
            "expat", "zlib", "krb5", "samba", "postgresql", "git", "vim", "tar"]
SEVS = ["Critical", "Important", "Important", "Moderate", "Moderate", "Moderate", "Low"]
CVES = ["CVE-2099-%04d" % n for n in range(1001, 1061)]
CVE_SEV = {c: rnd.choice(SEVS) for c in CVES}
CVE_PKG = {c: rnd.choice(PACKAGES) for c in CVES}
KEV_IDS = rnd.sample(CVES, 7)
KEV = {c: {"cveID": c, "dateAdded": "2099-01-%02d" % (i + 2), "knownRansomwareCampaignUse": "Known" if i % 3 == 0 else "Unknown",
           "vulnerabilityName": "Demo flaw %d" % (i + 1)} for i, c in enumerate(KEV_IDS)}
EPSS = {c: round(rnd.choice([0.002, 0.01, 0.03, 0.08, 0.14, 0.31, 0.62, 0.89]), 3) for c in CVES}
WIN_CVES = ["CVE-2099-%04d" % n for n in range(3001, 3041)]
EPSS.update({c: round(random.Random(c).choice([0.004, 0.02, 0.06, 0.12, 0.27, 0.71]), 3) for c in WIN_CVES})
for _i, _c in enumerate(WIN_CVES[:2]):
    KEV[_c] = {"cveID": _c, "dateAdded": "2099-01-%02d" % (_i + 20), "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "Demo Windows flaw"}
IMAGES = [("shop", "registry.example.com/shop/frontend", "4.2.1"), ("shop", "registry.example.com/shop/api", "4.2.1"),
          ("shop", "docker.io/library/redis", "7.2.4"), ("payments", "registry.example.com/pay/gateway", "2.9.0"),
          ("payments", "docker.io/library/postgres", "16.2"), ("monitoring", "quay.io/prometheus/prometheus", "v2.51.0"),
          ("monitoring", "docker.io/grafana/grafana", "10.4.2"), ("ingress", "docker.io/library/nginx", "1.25.4"),
          ("batch", "registry.example.com/batch/worker", "1.18.3"), ("auth", "quay.io/keycloak/keycloak", "24.0.1")]


class DemoFeeds:
    def __init__(self, settings):
        self.settings, self.at = settings, 1

    def get(self, force=False):
        return KEV, EPSS, {"kev": "demo KEV", "epss": "demo EPSS"}, []

    def ranker(self, force=False):
        c = self.settings.effective()
        return report.Ranker(KEV, EPSS, c.epss_min, c.kev_enabled, c.epss_enabled), {"kev": "demo KEV", "epss": "demo EPSS"}, []


class Day:
    """The state of the made-up estate on one day: older days have more open CVEs."""

    def __init__(self, ago):
        self.ago = ago
        self.k = ago / 14.0      # 0 today .. 1 two weeks ago

    def pick(self, key, pool, n):
        """The same shuffled order every day, so an older day is a superset of a newer one (a smooth trend)."""
        order = list(pool)
        random.Random(key).shuffle(order)
        n = max(0, int(round(n * (1 + 0.7 * self.k))))
        return order[:min(n, len(order))]


DAY = Day(0)


def kubernetes_reports():
    out = []
    for i, (ns, repo, tag) in enumerate(IMAGES):
        vulns = []
        for c in DAY.pick("k8s-%d" % i, CVES, random.Random(i).randint(1, 6)):
            vulns.append({"vulnerabilityID": c, "severity": {"Critical": "CRITICAL", "Important": "HIGH", "Moderate": "MEDIUM", "Low": "LOW"}[CVE_SEV[c]],
                          "resource": CVE_PKG[c], "fixedVersion": "%d.%d.%d" % (1 + i % 3, 2, 1), "title": "%s in %s" % (c, CVE_PKG[c])})
        server, _, name = repo.partition("/")
        out.append({"metadata": {"namespace": ns}, "report": {"registry": {"server": server}, "artifact": {"repository": name, "tag": tag},
                                                               "vulnerabilities": vulns}})
    return out


def fake_kubernetes(say):
    say("demo kubernetes")
    return report.kubernetes_raw(kubernetes_reports(), "demo-cluster")


def fake_run_host(cfg, target, record_key):
    host = target["host"].split(".")[0]
    os_name = next(o for h, _, o in LINUX_HOSTS if h == host)
    cves = DAY.pick("lx-" + host, CVES, random.Random(host).randint(2, 9))
    lines = ["##OS " + os_name, "##KERNEL 5.14.0-503.el9", "##LASTUPD 2026-12-%02d" % random.Random(host).randint(8, 26),
             "Updates Information Summary: available", "    %d Security notice(s)" % len(cves),
             "        %d Critical Security notice(s)" % sum(CVE_SEV[c] == "Critical" for c in cves),
             "        %d Important Security notice(s)" % sum(CVE_SEV[c] == "Important" for c in cves), "##LIST"]
    for c in cves:
        lines.append("%s %s/Sec. %s-1.%d.%d-1.el9.x86_64" % (c, CVE_SEV[c], CVE_PKG[c], int(c[-2:]) % 5, int(c[-3:]) % 9))
    lines.append("##END")
    return scan_linux.parse("\n".join(lines) + "\n")


def fake_run_windows(cfg, host):
    name = host.split(".")[0]
    ver = next(v for h, _, v in WINDOWS_HOSTS if h == name)
    build_no = "20348.2582" if ver == "2022" else "17763.5696"
    return {"os": "Microsoft Windows Server %s Standard" % ver, "installation": "Server", "arch": "64-bit", "display_version": "",
            "build": "10.0." + build_no, "hotfix": "KB5099%03d" % random.Random(name).randint(100, 999), "patched": "2026-12-1%d" % random.Random(name).randint(0, 9),
            "software": []}


def fake_msrc(cfg, start, warnings, log):
    months = []
    pids = {"1": "Windows Server 2022", "2": "Windows Server 2019"}
    vulns = {}
    for n in range(40):
        cve = "CVE-2099-%04d" % (3001 + n)
        age = DAY.ago
        fixed_2022 = "20348.%d" % (2600 + n * 7)
        fixed_2019 = "17763.%d" % (5700 + n * 7)
        if n > 40 - 4 - int(DAY.k * 12):      # patched on older days: later fixes appear as time passes
            pass
        vulns[cve] = {"severity": {"1": random.Random(cve).choice(["Critical", "Important", "Important", "Moderate"]),
                                   "2": random.Random(cve).choice(["Critical", "Important", "Important", "Moderate"])},
                      "fixes": {"1": [fixed_2022], "2": [fixed_2019]}, "title": "Windows %s remote code execution (demo)" % random.Random(cve).choice(
                          ["SMB", "Kerberos", "DNS", "RPC", "Print Spooler", "Hyper-V", "Netlogon"])}
    keep = list(vulns)[:max(6, int(len(vulns) * (0.55 + 0.4 * DAY.k)))]
    months.append(("2026-Dec", {"products": pids, "vulns": {c: vulns[c] for c in keep}}))
    return months


def compliance_fake_factory(rules_pass_rate):
    def run(targets, say):
        out = {}
        for t in targets:
            r = random.Random(t["host"])
            rules, n = [], dict.fromkeys(scan_compliance.STATUSES, 0)
            rate = rules_pass_rate - r.uniform(0, 0.18)
            for rule in t["rules"]:
                roll = r.random()
                st = "notest" if rule.get("kind") == "AUDIT" and roll < 0.1 else "pass" if roll < rate else "fail"
                tests = [] if st == "notest" else [{"title": "%s | %s" % (rule["id"], rule["title"][:90]), "result": st,
                                                    "message": "ok" if st == "pass" else "Command: check_%s: stdout: patterns not found: [expected setting]" % rule["id"].replace(".", "_"),
                                                    "err": ""}]
                n[st] += 1
                rules.append({**rule, "status": st, "tests": tests})
            n["checked"] = len(rules)
            scan_compliance.rescore(n)
            host = t["host"].split(".")[0]
            os_name = next((o for h, _, o in LINUX_HOSTS if h == host), "")
            if not os_name:
                ver = next((v for h, _, v in WINDOWS_HOSTS if h == host), "2022")
                os_name = "Windows Server %s Standard" % ver
            out[t["host"]] = {"os": os_name, "rules": rules, "counts": n, "content": ""}
        return out
    return run


K8S_CONTROLS = []
for i, (cid, name) in enumerate([
        ("5.1.1", "Ensure that the cluster-admin role is only used where required"),
        ("5.1.2", "Minimize access to secrets"), ("5.1.3", "Minimize wildcard use in Roles and ClusterRoles"),
        ("5.1.5", "Ensure that default service accounts are not actively used"),
        ("5.1.6", "Ensure that Service Account Tokens are only mounted where necessary"),
        ("5.2.2", "Minimize the admission of privileged containers"), ("5.2.3", "Minimize the admission of containers wishing to share the host process ID namespace"),
        ("5.2.4", "Minimize the admission of containers wishing to share the host IPC namespace"),
        ("5.2.5", "Minimize the admission of containers wishing to share the host network namespace"),
        ("5.2.6", "Minimize the admission of containers with allowPrivilegeEscalation"),
        ("5.2.7", "Minimize the admission of root containers"), ("5.2.8", "Minimize the admission of containers with the NET_RAW capability"),
        ("5.2.9", "Minimize the admission of containers with added capabilities"),
        ("5.3.2", "Ensure that all Namespaces have Network Policies defined"), ("5.4.1", "Prefer using secrets as files over secrets as environment variables"),
        ("5.7.1", "Create administrative boundaries between resources using namespaces"),
        ("5.7.3", "Apply Security Context to Your Pods and Containers"), ("5.7.4", "The default namespace should not be used")]):
    K8S_CONTROLS.append({"id": cid, "name": name, "checks": [{"id": "AVD-KSV-%04d" % (i + 1)}]})
K8S_CONTROLS.append({"id": "5.5.1", "name": "Configure Image Provenance using ImagePolicyWebhook admission controller"})
K8S_CONTROLS.append({"id": "1.1.1", "name": "Ensure that the API server pod specification file permissions are set to 600 or more restrictive",
                     "checks": [{"id": "AVD-KCV-0048"}]})


def k8s_config_reports():
    out = []
    for ns in ("shop", "payments", "monitoring", "ingress", "batch", "auth"):
        for w in range(3):
            checks = []
            for i, c in enumerate(K8S_CONTROLS):
                if not c.get("checks"):
                    continue
                cid = c["checks"][0]["id"]
                if cid.startswith("AVD-KCV"):
                    continue
                ok = i not in (0, 3, 5, 9, 12, 14) or random.Random("%s%d%d" % (ns, w, i)).random() < 0.7
                checks.append({"checkID": cid, "success": ok, "messages": ["%s-%d in %s does not meet the control" % ("workload", w, ns)]})
            out.append({"metadata": {"name": "deployment-%s-%d" % (ns, w), "namespace": ns, "labels": {}}, "report": {"checks": checks}})
    return out


def backdate(db, scan_model, scan_id, ago, hour=5):
    when = utcnow().replace(hour=hour, minute=0, second=0, microsecond=0) - datetime.timedelta(days=ago)
    with db.Session() as s, s.begin():
        sc = s.get(scan_model, scan_id)
        sc.created_at = when
        if hasattr(sc, "started_at"):
            sc.started_at, sc.finished_at = when, when + datetime.timedelta(minutes=4)
        if scan_model is Scan:
            for pr in s.scalars(select(PlatformResult).where(PlatformResult.scan_id == scan_id)):
                pr.scanned_at = when
                st = s.get(ResultStats, pr.id)
                if st is not None:
                    st.scanned_at = when
        else:
            for cr in s.scalars(select(ComplianceResult).where(ComplianceResult.scan_id == scan_id)):
                if hasattr(cr, "scanned_at"):
                    cr.scanned_at = when


def main():
    global DAY
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--benchmarks", nargs="*", default=[], help="CIS benchmark zips to load")
    ap.add_argument("--days", type=int, default=14)
    args = ap.parse_args()
    data = tempfile.mkdtemp(prefix="securitas-demo-")
    cfg = Config(database_url="sqlite:///" + os.path.join(data, "demo.db"), data_dir=data, secure_cookies=False, admin_password=PASSWORD,
                 secret_key="demo-secret-key", base_url="https://securitas.example.com", cluster_name="demo-cluster", port=args.port,
                 ssh_user="svc-securitas", ssh_key="demo", winrm_user="CORP\\svc-securitas", winrm_password="demo",
                 schedules={"kubernetes": "0 5 * * *", "linux": "0 5 * * *", "windows": "30 5 * * *"})
    from securitas import k8s as _k8s
    mock.patch.object(_k8s, "available", lambda c: True).start()
    app, db, jobs = build(cfg, start_threads=False, scanners={"kubernetes": fake_kubernetes})
    jobs.feeds = DemoFeeds(jobs.settings)
    jobs.scanners.update({"linux": jobs._scan_linux, "windows": jobs._scan_windows})
    with db.Session() as s, s.begin():
        for h, label, _ in LINUX_HOSTS:
            s.add(Target(platform="linux", host=h + ".example.com", label=label, host_key="ssh-ed25519 AAAA-demo"))
        for h, label, _ in WINDOWS_HOSTS:
            s.add(Target(platform="windows", host=h + ".corp.example.com", label=label))
        u = s.scalar(select(User).where(User.username == "admin"))
        u.display_name = "Demo Admin"
        for name, perms, used in (("semaphore", ["view", "target.edit", "scan.run"], 2), ("grafana-reader", ["view"], 26)):
            s.add(ApiToken(name=name, token_hash=auth.token_hash(auth.new_api_token()), perms=perms, created_by="Demo Admin",
                           created_at=utcnow() - datetime.timedelta(days=30), last_used=utcnow() - datetime.timedelta(minutes=used)))
    for path in args.benchmarks:
        with open(path, "rb") as f:
            b = compliance.parse_zip(f.read(), os.path.basename(path))
        with db.Session() as s, s.begin():
            compliance.store(s, b, open(path, "rb").read(), "admin", cfg.timezone)

    patches = [mock.patch.object(scan_linux, "run_host", fake_run_host), mock.patch.object(scan_windows, "run_host", fake_run_windows),
               mock.patch.object(feeds, "msrc_months", fake_msrc)]
    for p in patches:
        p.start()
    for ago in range(args.days, -1, -1):
        DAY = Day(ago)
        with db.Session() as s, s.begin():
            sc = jobs.enqueue(s, ["kubernetes", "linux", "windows"], "schedule", "")
            sid = sc.id
        sid = jobs._claim() or sid
        jobs.run_scan(sid)
        backdate(db, Scan, sid, ago)
    DAY = Day(0)
    print("vulnerability scans done", flush=True)
    from securitas import k8s
    for p in (mock.patch.object(k8s, "compliance_controls", lambda cfg, spec: K8S_CONTROLS),
              mock.patch.object(k8s, "config_reports", lambda cfg: k8s_config_reports()),
              mock.patch.object(k8s, "node_versions", lambda cfg: ["v1.33.1+k3s1"])):
        p.start()
    jobs.compliance_scanners = {"linux": compliance_fake_factory(0.78), "windows": compliance_fake_factory(0.66),
                                "kubernetes": jobs._comp_kubernetes}
    for ago in (35, 28, 21, 14, 7, 0):
        plats = ["linux", "windows", "kubernetes"]
        with db.Session() as s, s.begin():
            cs = jobs.enqueue_compliance(s, plats, "schedule", "")
            cid = cs.id
        cid = jobs._claim_compliance() or cid
        jobs.run_compliance(cid)
        backdate(db, ComplianceScan, cid, ago, hour=6)
    print("compliance scans done", flush=True)
    return app, db, jobs, cfg, args


if __name__ == "__main__":
    app, db, jobs, cfg, args = main()
    import uvicorn
    threading.Thread(target=lambda: uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning"), daemon=True).start()
    print("demo ready: http://127.0.0.1:%d/  (admin / %s)" % (args.port, PASSWORD), flush=True)
    while True:
        time.sleep(3600)
