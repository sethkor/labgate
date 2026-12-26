"""labgate: the gateway core that labgate-api runs on.

The entry, labgate-api, puts the directory holding this package on sys.path and imports it. Installed, the modules
are at /etc/labgate/lib/, root 0644 in root 0755 directories, installed as one tree by install.sh and swapped in
whole, so no call imports half of one tree and half of the other. Stdlib, and PyYAML for labgate.config.
"""

__version__ = "0.14.0"
PLUGIN_API = 1   # lib/plugins/<name>.py's register(api) contract; bumped on an incompatible change
