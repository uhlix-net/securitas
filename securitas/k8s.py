"""Kubernetes API calls: read Trivy Operator's reports (vulnerability, and for compliance the configuration and
RBAC ones) and the node versions, all read-only, and read / replace the ingress TLS
Secrets named in SECURITAS_TLS_SECRETS (Settings > Certificates; the chart's Role allows only get and patch on
exactly those Secrets)."""
import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

GROUP, VERSION = "aquasecurity.github.io", "v1alpha1"
SA = "/var/run/secrets/kubernetes.io/serviceaccount"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """An API server does not redirect; following one would send the bearer token somewhere else."""

    def redirect_request(self, *args):
        return None


def _opener(ctx):
    # No proxy for the API server, even when HTTPS_PROXY is set for the feed downloads.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                       _NoRedirect())


def list_reports(cfg):
    if cfg.reports_file:
        with open(cfg.reports_file) as f:
            return json.load(f).get("items", [])
    if cfg.api_url:
        base, ctx, token = cfg.api_url.rstrip("/"), ssl.create_default_context(), None
    else:
        host = os.environ.get("KUBERNETES_SERVICE_HOST")
        if not host:
            raise RuntimeError("not running in a cluster: set SECURITAS_API_URL or SECURITAS_REPORTS_FILE")
        if ":" in host:
            host = f"[{host}]"
        base = f"https://{host}:{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}"
        ctx = ssl.create_default_context(cafile=os.path.join(SA, "ca.crt"))
        token = open(os.path.join(SA, "token")).read().strip()  # re-read each time: projected tokens rotate
    return _fetch_reports(cfg, base, ctx, token)


def list_all_reports(cfg, say=lambda m: None):
    """Reports of this cluster and of every extra cluster, each marked with its cluster name in "_cluster".
    Returns (reports, warnings). A cluster that cannot be read is a warning, as long as another one can."""
    own = cfg.cluster_name or "cluster"
    sources = [(own, lambda: list_reports(cfg))]
    for c in cfg.extra_clusters:
        sources.append((c["name"], lambda c=c: _remote_reports(cfg, c)))
    reports, warnings = [], []
    for name, read in sources:
        try:
            items = read()
        except Exception as e:
            if len(sources) == 1:
                raise
            warnings.append("Cluster %s could not be read, so its images are missing: %s" % (name, str(e) or type(e).__name__))
            continue
        say("kubernetes: %s: %d vulnerability reports" % (name, len(items)))
        reports += [dict(r, _cluster=name) for r in items]
    if len(warnings) == len(sources):
        raise RuntimeError("; ".join(warnings))
    return reports, warnings


def _remote_access(cluster):
    """(SSL context, token) of a cluster from the Helm values (files) or from Settings > Clusters (values)."""
    if "token_file" in cluster:
        ctx = ssl.create_default_context(cafile=cluster["ca_file"])
        with open(cluster["token_file"]) as f:       # read each time, so a replaced Secret is picked up
            return ctx, f.read().strip()
    if not cluster.get("token"):
        raise RuntimeError("the saved token cannot be decrypted (was SECURITAS_SECRET_KEY changed?): enter it again")
    return ssl.create_default_context(cadata=cluster["ca_pem"]), cluster["token"]


def test_cluster(cfg, cluster):
    """Ask for one report, to prove the address, certificate, token and permission. Returns how many came back."""
    ctx, token = _remote_access(cluster)
    url = "%s/apis/%s/%s/vulnerabilityreports?limit=1" % (cluster["api_url"].rstrip("/"), GROUP, VERSION)
    req = urllib.request.Request(url, headers={"Accept": "application/json", "Authorization": "Bearer " + token})
    try:
        with _opener(ctx).open(req, timeout=20) as r:
            return len(json.load(r).get("items", []))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError("VulnerabilityReport API not found: is Trivy Operator installed?") from None
        if e.code in (401, 403):
            raise RuntimeError("the token was refused, or may not list VulnerabilityReports (HTTP %d)" % e.code) from None
        raise


def _remote_reports(cfg, cluster):
    ctx, token = _remote_access(cluster)
    return _fetch_reports(cfg, cluster["api_url"].rstrip("/"), ctx, token)


def _fetch_reports(cfg, base, ctx, token):
    op = _opener(ctx)
    paths = [f"/apis/{GROUP}/{VERSION}/namespaces/{urllib.parse.quote(ns)}/vulnerabilityreports" for ns in cfg.namespaces] \
        or [f"/apis/{GROUP}/{VERSION}/vulnerabilityreports"]
    items = []
    for path in paths:
        cont = ""
        while True:
            q = "?limit=200" + ("&continue=" + urllib.parse.quote(cont) if cont else "")
            headers = {"Accept": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            try:
                with op.open(urllib.request.Request(base + path + q, headers=headers), timeout=60) as r:
                    doc = json.load(r)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    raise RuntimeError("VulnerabilityReport API not found: is Trivy Operator installed?") from None
                if e.code in (401, 403):
                    raise RuntimeError(f"not allowed to list VulnerabilityReports (HTTP {e.code}): check the RBAC rules") from None
                raise
            items += doc.get("items", [])
            cont = (doc.get("metadata") or {}).get("continue") or ""
            if not cont:
                break
    return items


def _api(cfg):
    """(base URL, SSL context, bearer token or None) for the in-cluster API, or SECURITAS_API_URL."""
    if cfg.api_url:
        return cfg.api_url.rstrip("/"), ssl.create_default_context(), None
    host = os.environ.get("KUBERNETES_SERVICE_HOST")
    if not host:
        raise RuntimeError("not running in a cluster")
    if ":" in host:
        host = f"[{host}]"
    base = f"https://{host}:{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}"
    ctx = ssl.create_default_context(cafile=os.path.join(SA, "ca.crt"))
    return base, ctx, open(os.path.join(SA, "token")).read().strip()


def _namespace(cfg):
    if cfg.namespace:
        return cfg.namespace
    try:
        return open(os.path.join(SA, "namespace")).read().strip()
    except OSError:
        raise RuntimeError("the pod's namespace is not known (SECURITAS_NAMESPACE)") from None


def _secret_call(cfg, name, method="GET", body=None):
    if name not in cfg.tls_secrets:
        raise RuntimeError("%s is not one of the TLS Secrets Securitas may manage" % name)
    base, ctx, token = _api(cfg)
    url = "%s/api/v1/namespaces/%s/secrets/%s" % (base, urllib.parse.quote(_namespace(cfg)), urllib.parse.quote(name))
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/strategic-merge-patch+json"
    try:
        with _opener(ctx).open(urllib.request.Request(url, data=data, headers=headers, method=method), timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError("Secret %s does not exist in namespace %s" % (name, _namespace(cfg))) from None
        if e.code in (401, 403):
            raise RuntimeError("not allowed to %s Secret %s (HTTP %d): check the chart's ingress.manageCertificates Role"
                               % ("read" if method == "GET" else "change", name, e.code)) from None
        raise


def get_tls_secret(cfg, name):
    """(tls.crt PEM bytes, has a key) of a managed TLS Secret. The key itself is never returned."""
    doc = _secret_call(cfg, name)
    d = doc.get("data") or {}
    return base64.b64decode(d.get("tls.crt", "")), bool(d.get("tls.key"))


def put_tls_secret(cfg, name, cert_pem, key_pem):
    """Replace tls.crt and tls.key of a managed TLS Secret (the ingress controller picks it up by itself)."""
    _secret_call(cfg, name, "PATCH", {"data": {"tls.crt": base64.b64encode(cert_pem).decode(),
                                               "tls.key": base64.b64encode(key_pem).decode()}})


def _read(cfg, path, what):
    """GET one API path as JSON."""
    base, ctx, token = _api(cfg)
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        with _opener(ctx).open(urllib.request.Request(base + path, headers=headers), timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError("%s not found: is Trivy Operator installed?" % what) from None
        if e.code in (401, 403):
            raise RuntimeError("not allowed to read %s (HTTP %d): check the RBAC rules" % (what, e.code)) from None
        raise


def _list(cfg, path, what):
    items, cont = [], ""
    while True:
        doc = _read(cfg, path + "?limit=100" + ("&continue=" + urllib.parse.quote(cont) if cont else ""), what)
        items += doc.get("items", [])
        cont = (doc.get("metadata") or {}).get("continue") or ""
        if not cont:
            return items


def compliance_controls(cfg, name):
    """The controls of a Trivy Operator compliance benchmark (its spec; any report in it is ignored)."""
    doc = _read(cfg, f"/apis/{GROUP}/{VERSION}/clustercompliancereports/{urllib.parse.quote(name)}",
                "the compliance benchmark " + name)
    return ((doc.get("spec") or {}).get("compliance") or {}).get("controls") or []


def config_reports(cfg):
    """Trivy Operator's configuration audit and RBAC assessment reports, namespaced and cluster-wide."""
    items = []
    for kind in ("configauditreports", "rbacassessmentreports"):
        for path in [f"/apis/{GROUP}/{VERSION}/namespaces/{urllib.parse.quote(ns)}/{kind}" for ns in cfg.namespaces] \
                or [f"/apis/{GROUP}/{VERSION}/{kind}"]:
            items += _list(cfg, path, kind)
    for kind in ("clusterconfigauditreports", "clusterrbacassessmentreports"):
        items += _list(cfg, f"/apis/{GROUP}/{VERSION}/{kind}", kind)
    return items


def node_versions(cfg):
    """The kubelet version of every node, e.g. ['v1.33.13+k3s2', ...]."""
    return [((n.get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion", "")
            for n in _list(cfg, "/api/v1/nodes", "nodes")]


def available(cfg):
    """True when there is a Kubernetes API to ask (in a cluster, or SECURITAS_API_URL)."""
    return bool(cfg.api_url or (os.environ.get("KUBERNETES_SERVICE_HOST") and not cfg.reports_file))
