"""Kubernetes compliance: the CIS Kubernetes Benchmark, judged from Trivy Operator's configuration and RBAC reports.

Trivy Operator ships the list of CIS controls and the check IDs behind each (ClusterComplianceReport k8s-cis-1.23,
spec only). Securitas matches those IDs against the checks in the operator's ConfigAuditReports and RBAC
assessment reports. A control fails when any resource fails one of its checks, and passes only when at least one
resource was checked and none failed. So the operator has to record passed checks too
(trivyOperator.reportRecordFailedChecksOnly: "false"). The operator's own summary report is not used: it counts a
control nothing was checked for as passed.

On k3s the control plane and kubelet run inside one process, with none of the files and command lines Trivy's node
checks look for; those checks "pass" on nothing, so their controls are reported as not checked.
"""
from . import k8s, scan_compliance

SPEC = "k8s-cis-1.23"
KEY = "CIS-Kubernetes-1.23"                  # exceptions are kept under "CIS-Kubernetes"
NAME = "CIS Kubernetes Benchmark 1.23 · Trivy Operator"
NODE_PREFIX = "AVD-KCV-"                     # checks run on the nodes (control plane, etcd, kubelet)
SHOWN_FAILURES = 20                          # failing resources listed per control

WHY_MANUAL = "CIS marks this control for manual review: there is no automated check."
WHY_K3S = ("Not checked on k3s: its control plane and kubelet run inside one process, so Trivy's node check has "
           "nothing to inspect.")
WHY_NODE = "Not checked: Securitas does not read node check results yet."
WHY_NOTHING = "Not checked: no resource in Trivy Operator's reports was tested for this control."


def resource_name(report):
    meta = report.get("metadata") or {}
    labels = meta.get("labels") or {}
    kind = labels.get("trivy-operator.resource.kind", "")
    name = labels.get("trivy-operator.resource.name") or meta.get("name", "?")
    ns = labels.get("trivy-operator.resource.namespace") or meta.get("namespace", "")
    return " ".join(x for x in (kind, (ns + "/" if ns else "") + name) if x)


def evaluate(controls, reports, k3s=False):
    """controls: the benchmark's [{id, name, checks: [{id}]}]; reports: Trivy Operator report objects.
    Returns (rule results, counts) in the shape of the host checks."""
    passed, failed = {}, {}                  # check ID -> resources
    for rep in reports:
        who = resource_name(rep)
        for c in (rep.get("report") or {}).get("checks") or []:
            cid = c.get("checkID")
            if not cid:
                continue
            if c.get("success"):
                passed.setdefault(cid, set()).add(who)
            else:
                msg = "; ".join(c.get("messages") or []) or c.get("title", "")
                failed.setdefault(cid, {})[who] = msg
    out, n = [], dict.fromkeys(scan_compliance.STATUSES, 0)
    for ctl in controls:
        ids = [c.get("id", "") for c in ctl.get("checks") or []]
        title = str(ctl.get("name", ""))[:500]
        bad = {who: msg for i in ids for who, msg in failed.get(i, {}).items()}
        good = {who for i in ids for who in passed.get(i, ())} - set(bad)
        tests = []
        if not ids:
            why = WHY_MANUAL
        elif all(i.startswith(NODE_PREFIX) for i in ids):
            why = WHY_K3S if k3s else WHY_NODE
        elif not bad and not good:
            why = WHY_NOTHING
        else:
            why = ""
        if why:
            st = "notest"
            tests.append({"title": why, "result": "manual", "message": "", "err": ""})
        else:
            st = "fail" if bad else "pass"
            for who in sorted(bad)[:SHOWN_FAILURES]:
                tests.append({"title": who, "result": "fail", "message": str(bad[who])[:600], "err": ""})
            if len(bad) > SHOWN_FAILURES:
                tests.append({"title": "and %d more resources failed" % (len(bad) - SHOWN_FAILURES), "result": "fail",
                              "message": "", "err": ""})
            if good:
                tests.append({"title": "%d resource%s passed" % (len(good), "" if len(good) == 1 else "s"),
                              "result": "pass", "message": "", "err": ""})
        n[st] += 1
        out.append({"id": str(ctl.get("id", "")), "title": title, "kind": "", "status": st, "tests": tests})
    n["checked"] = len(out)
    scan_compliance.rescore(n)
    return out, n


def scan(cfg, targets, say):
    """The Jobs compliance checker for Kubernetes: {host: result | Exception} for the one 'cluster' target."""
    controls = k8s.compliance_controls(cfg, SPEC)
    reports = k8s.config_reports(cfg)
    if not any((r.get("report") or {}).get("checks") for r in reports):
        raise RuntimeError("Trivy Operator has no configuration or RBAC reports: turn on "
                           "configAuditScannerEnabled and rbacAssessmentScannerEnabled")
    versions = k8s.node_versions(cfg)
    k3s = any("+k3s" in v for v in versions)
    say("kubernetes: %d configuration and RBAC reports, %d controls" % (len(reports), len(controls)))
    rules, counts = evaluate(controls, reports, k3s)
    if not counts["pass"] and not counts["fail"]:
        raise RuntimeError("no control could be checked from Trivy Operator's reports")
    say("kubernetes: %d passed, %d failed, %d not checked" % (counts["pass"], counts["fail"], counts["notest"]))
    result = {"os": "Kubernetes %s" % (versions[0] if versions else ""), "rules": rules, "counts": counts,
              "content": ""}
    return {t["host"]: result for t in targets}
