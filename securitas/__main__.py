import logging
import signal
import sys

from .config import Config
from .server import serve


def token_cli(argv):
    """python -m securitas token create --name semaphore --perms target.edit,scan.run | list | disable NAME | delete NAME"""
    import argparse
    from . import auth
    from .db import ApiToken, Database, audit, select
    ap = argparse.ArgumentParser(prog="securitas token", description="Manage API tokens (the database comes from the usual SECURITAS_* settings).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--name", required=True)
    c.add_argument("--perms", required=True, help="comma-separated: " + ", ".join(auth.API_PERMS))
    sub.add_parser("list")
    for n in ("disable", "enable", "delete"):
        sub.add_parser(n).add_argument("name")
    args = ap.parse_args(argv)
    db = Database(Config.from_env().database_url)
    db.create()
    with db.Session() as s, s.begin():
        if args.cmd == "create":
            perms = [p.strip() for p in args.perms.split(",") if p.strip()]
            if not perms or any(p not in auth.API_PERMS for p in perms) or not __import__("re").fullmatch(r"[A-Za-z0-9._-]{1,64}", args.name):
                raise SystemExit("name: letters, digits, . _ - ; perms: any of " + ", ".join(auth.API_PERMS))
            if s.scalar(select(ApiToken).where(ApiToken.name == args.name)):
                raise SystemExit("A token named %s already exists." % args.name)
            tok = auth.new_api_token()
            s.add(ApiToken(name=args.name, token_hash=auth.token_hash(tok), perms=perms, created_by=""))
            audit(s, "", "", "token.created", "%s (%s) from the command line" % (args.name, ", ".join(perms)))
            print(tok)    # the only time it is shown
        elif args.cmd == "list":
            for t in s.scalars(select(ApiToken).order_by(ApiToken.name)):
                print("%-24s %-8s %s" % (t.name, "disabled" if t.disabled else "active", ",".join(t.perms or [])))
        else:
            t = s.scalar(select(ApiToken).where(ApiToken.name == args.name))
            if t is None:
                raise SystemExit("No token named %s." % args.name)
            if args.cmd == "delete":
                s.delete(t)
            else:
                t.disabled = args.cmd == "disable"
            audit(s, "", "", "token." + {"delete": "deleted", "disable": "disabled", "enable": "enabled"}[args.cmd], "%s from the command line" % args.name)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "token":
        return token_cli(sys.argv[2:])
    logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for name in ("weasyprint", "weasyprint.progress", "fontTools", "paramiko", "pypsrp", "spnego", "httpx", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)
    logging.getLogger("weasyprint").setLevel(logging.ERROR)   # CSS it does not support is ignored, not an error
    # Running as PID 1 in a container: exit promptly on SIGTERM instead of waiting to be killed.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    serve(Config.from_env())


if __name__ == "__main__":
    main()
