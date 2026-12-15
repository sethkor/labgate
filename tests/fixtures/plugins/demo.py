"""A demonstration plugin for the tests (tests/stubhttp.py's Gateway(plugins=True) installs it into lib/plugins/).

It adds three roles and nothing else, the shapes a site's own plugin uses:
- vm and probe: narrow roles with a prefix, each running one fixed command (`<prefix> <verb> <arg>`), never a
  REST call, so their keys can do that one job alone;
- scoped: a role without a prefix and without targets of its own, which labgate.yaml's writes: rules may name.
Its commands answer without touching anything.
"""
from labgate.plugins import Role

PLUGIN_API = 1


def _verb(prefix):
    def run(args, argv):
        if len(args) != 3 or args[1] not in ("status", "start"):
            return 400, {"error": f"{prefix}: status|start <id>"}
        return 200, {prefix: args[1], "id": args[2]}
    return run


def register(api):
    api.role("vm", Role(("vm-only", "the vm key may only run: vm status|start <id>"), prefix="vm",
                        commands={"vm": _verb("vm")}, reads_secrets=False, help=False))
    api.role("probe", Role(("probe-only", "the probe key may only run: probe status <id>"), prefix="probe",
                           commands={"probe": _verb("probe")}, reads_secrets=False, help=False))
    api.role("scoped", Role(("scoped-only", "the scoped key may only run the calls its rules allow")))
