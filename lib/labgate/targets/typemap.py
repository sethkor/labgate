"""labgate.targets.typemap: each device type's module by its TYPE (unifi-network → targets/unifi_network.py …), one
map for labgate.cli (which makes labgate.yaml's targets with it) and labgate.setup (allow suggest reads a module's
COMMAND_WRITES and COMMAND_READS). Not in targets/__init__, which every type module imports. Every import at the top
(install.sh swaps lib/ under running calls).
"""
from labgate.targets import (frigate, home_assistant, proxmox_backup, proxmox_ve, unifi_access, unifi_network,
                             unifi_protect)

TYPE_MODULES = {m.TYPE: m for m in (unifi_network, unifi_protect, unifi_access, home_assistant, proxmox_ve,
                                     proxmox_backup, frigate)}
