"""The tests' handle on the entry and labgate's modules.

Each name a suite patches (rest, post, …) is an attribute of the labgate module that defines it (http.rest,
policy.post), read there at each call. load(path) runs the entry as a module with a fresh copy of labgate's modules
(the ones a previous load imported are dropped from sys.modules first, so each load starts from its own labgate.yaml
and patches don't leak between copies), and returns a Core: reading or setting core.<name> reads or sets that name
on the one module that defines it. A name no module defines, or one two modules define, raises: a patch never lands
somewhere it does nothing. Suites may also import the modules themselves after a load (from labgate import http) and
patch them by name.
"""
import ast
import importlib.machinery
import importlib.util
import sys

# Where a name is looked for, the entry's own module last (labgate-ssh's audit and post_refusal, the imported modules)
MODULES = ("cli", "help", "git", "keys", "certs", "targets.unifi_network", "targets.unifi_protect",
           "targets.unifi_access", "targets.home_assistant", "targets.proxmox_ve", "targets.proxmox_backup",
           "targets.frigate", "targets", "listen", "websocket", "http", "secrets", "policy", "gateway", "common", "config", "gitpush",
           "plugins", "sshkeys")


class Core:
    """hl's names, each read from and written to the module that defines it."""

    def __init__(self, entry):
        # Those the entry imported
        mods = [sys.modules["labgate." + m] for m in MODULES if "labgate." + m in sys.modules]
        # The plugins that loaded (lib/plugins/, labgate.policy.PLUGINS), asked only for a name no core module has
        # (a plugin's module-level names are reached through hl.<name> like a core module's)
        pol = sys.modules.get("labgate.policy")
        plugs = list(pol.PLUGINS.modules.values()) if pol is not None and getattr(pol, "PLUGINS", None) else []
        object.__setattr__(self, "_entry", entry)
        object.__setattr__(self, "_mods", mods)
        object.__setattr__(self, "_plugins", plugs)
        object.__setattr__(self, "_imported", {m.__name__: _imports(m.__file__) for m in mods + plugs})

    def _owner(self, name):
        """The module that defines name (bound there by its own code, not by an import), or None when only imports
        have it. Raises AttributeError when none has it, or two define it. What it's bound to now doesn't matter, so a
        name a test has already patched still has its home."""
        for group in (self._mods, self._plugins):
            owners = [m for m in group if name in vars(m) and name not in self._imported[m.__name__]]
            if len(owners) > 1:
                raise AttributeError(f"{name}: defined in {', '.join(m.__name__ for m in owners)}; patch one by name")
            if owners:
                return owners[0]
            if group is self._mods and (any(name in vars(m) for m in self._mods) or hasattr(self._entry, name)):
                return None
        raise AttributeError(f"no labgate module defines {name}")

    def __getattr__(self, name):
        m = self._owner(name)
        if m is not None:
            return getattr(m, name)
        for m in self._mods:   # an import (os, a labgate module, urlparse): the same object wherever it's bound
            if name in vars(m):
                return vars(m)[name]
        return getattr(self._entry, name)

    def __setattr__(self, name, value):
        m = self._owner(name)
        if m is None:
            raise AttributeError(f"{name}: no labgate module defines it (an import?); patch its module by name")
        setattr(m, name, value)


def _imports(path):
    """The names a module's top-level imports bind (import os → os; from labgate import http → http)."""
    with open(path) as f:
        tree = ast.parse(f.read())
    return {(a.asname or a.name).split(".")[0] for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
            for a in n.names}


def load(path, name="hl"):
    """Run the entry at path as module name, with labgate's modules imported afresh, and return its Core."""
    for k in [k for k in sys.modules if k == "labgate" or k.startswith("labgate.")]:
        del sys.modules[k]
    loader = importlib.machinery.SourceFileLoader(name, path)
    entry = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(entry)
    return Core(entry)
