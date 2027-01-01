"""Other Kubernetes clusters added in the web UI (Settings > Clusters).

They are kept in one `settings` row. Each token is encrypted with SECURITAS_SECRET_KEY and never shown again. A new
address or CA certificate needs the token typed again, so a saved token is only ever sent where it was meant for.
Clusters from the Helm value config.extraClusters are separate: they are listed, but only the deployment changes them.
"""
import base64
import re
import secrets
import ssl
import urllib.parse

from .db import get_setting, set_setting, utcnow

ROW = "clusters"
OWN_ROW = "cluster_own_name"   # a new name for the cluster Securitas runs in
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")


class ClusterError(ValueError):
    pass


def saved(s):
    return [dict(c) for c in (get_setting(s, ROW, []) or [])]


def _name(value, taken):
    v = " ".join((value or "").split())
    if not NAME_RE.fullmatch(v) or "," in v:
        raise ClusterError("Enter a name of up to 64 letters, digits, spaces, dots, dashes or underscores.")
    if v.lower() in {t.lower() for t in taken}:
        raise ClusterError("A cluster called %s already exists." % v)
    return v


def _url(value):
    v = (value or "").strip().rstrip("/")
    try:
        u = urllib.parse.urlsplit(v)
        u.port                                          # raises on a port that is not a number
    except ValueError:
        u = None
    if u is None or u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ClusterError("Enter the API address as https://host:port.")
    return v


def _ca(value):
    """PEM text, or the base64 of it as a kubeconfig or Secret shows it."""
    v = (value or "").strip().replace("\r\n", "\n")
    if v and "-----BEGIN" not in v:
        try:
            v = base64.b64decode("".join(v.split()), validate=True).decode().strip()
        except ValueError:
            v = ""
    try:
        if "-----BEGIN CERTIFICATE-----" not in v or len(v) > 65536:
            raise ssl.SSLError()
        ssl.create_default_context(cadata=v)
    except (ssl.SSLError, ValueError):
        raise ClusterError("Paste the cluster's CA certificate in PEM format.")
    return v + "\n"


def _token(value):
    v = (value or "").strip()
    if not v or len(v) > 8192 or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", v):
        raise ClusterError("Paste the service account token, on one line.")
    return v


def own_name(s):
    return get_setting(s, OWN_ROW, "") or ""


def rename(s, cid, name, current_own, fixed):
    """New name for an added cluster, or (cid "") for the cluster Securitas runs in. Returns (old, new).
    fixed: the names from the Helm values, which only the deployment changes."""
    items = saved(s)
    entry = next((c for c in items if c["id"] == cid), None) if cid else None
    if cid and entry is None:
        raise ClusterError("No such cluster.")
    old = entry["name"] if entry else current_own
    others = [c["name"] for c in items if c is not entry] + list(fixed) + ([current_own] if entry else [])
    new = _name(name, others)
    if entry:
        entry["name"] = new
        set_setting(s, ROW, items)
    else:
        set_setting(s, OWN_ROW, new)
    return old, new


def add(s, form, reserved, encrypt, user):
    items = saved(s)
    entry = {"id": secrets.token_hex(6), "name": _name(form.get("name"), list(reserved) + [c["name"] for c in items]),
             "api_url": _url(form.get("api_url")), "ca": _ca(form.get("ca")), "token": encrypt(_token(form.get("token"))),
             "enabled": True, "at": utcnow().isoformat(timespec="seconds"), "by": user}
    set_setting(s, ROW, items + [entry])
    return entry


def update(s, cid, form, encrypt, user):
    """Address, certificate and token of one cluster. Blank certificate and token keep the saved ones, but only
    while the address is unchanged. rename() changes the name."""
    items = saved(s)
    entry = next((c for c in items if c["id"] == cid), None)
    if entry is None:
        raise ClusterError("No such cluster.")
    url = _url(form.get("api_url"))
    ca = _ca(form.get("ca")) if (form.get("ca") or "").strip() else entry["ca"]
    token = (form.get("token") or "").strip()
    if (url != entry["api_url"] or ca != entry["ca"]) and not token:
        raise ClusterError("Enter the token again when you change the address or the certificate.")
    entry.update(api_url=url, ca=ca, at=utcnow().isoformat(timespec="seconds"), by=user)
    if token:
        entry["token"] = encrypt(_token(token))
    set_setting(s, ROW, items)
    return entry


def change(s, cid, action):
    """enable, disable or delete."""
    items = saved(s)
    entry = next((c for c in items if c["id"] == cid), None)
    if entry is None:
        raise ClusterError("No such cluster.")
    if action == "delete":
        items.remove(entry)
    else:
        entry["enabled"] = action == "enable"
    set_setting(s, ROW, items)
    return entry


def connection(entry, decrypt):
    """A saved cluster as the reader takes it. A token that cannot be decrypted stays in the list without one, so the
    scan says so instead of silently leaving the cluster out."""
    return {"name": entry["name"], "api_url": entry["api_url"], "ca_pem": entry["ca"],
            "token": decrypt(entry.get("token", ""))}
