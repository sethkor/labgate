"""A plugin with one scheduled action, for tests/docker-image.sh: its run leaves a file in the state directory, saying
which user and role it ran as."""
import os

from labgate import gateway
from labgate.targets import Target

PLUGIN_API = 1


def tick(word, ts):
    with open(os.path.join(gateway.STATE_DIR, "ticked"), "w") as f:
        f.write(f"{os.getuid()} {gateway.role('')}\n")
    print("event=printed by a plugin")   # like an audit line, which it mustn't pass for
    return 200, {"ran": word}


def register(api):
    api.target("tick", Target(base=lambda env: "tick", auth=lambda env: {}, ctx=lambda env: None, probe=None,
                              probe_fn=lambda env: "tick: ok", commands={"tick": tick}, reads=True,
                              title="tick (tests)"))
    api.action("tick", "tick", 60)
