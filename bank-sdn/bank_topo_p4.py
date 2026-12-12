"""Bank SDN leaf-spine topology (Phase 4): redundant paths for ECMP.

Usage: sudo python3 bank_topo_p4.py
"""
from functools import partial

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

from fabric import (HOST_IP, HOST_LEAF, LEAVES, SPINES, host_mac, host_port,
                    spine_port, uplink_port)


def build():
    sw = partial(OVSSwitch, datapath='user', protocols='OpenFlow13')
    net = Mininet(switch=sw, link=TCLink, controller=None)
    net.addController('c0', controller=RemoteController,
                      ip='127.0.0.1', port=6633)

    sws = {d: net.addSwitch('s%d' % d) for d in SPINES + LEAVES}
    for spine in SPINES:
        for leaf in LEAVES:
            net.addLink(sws[leaf], sws[spine],
                        port1=uplink_port(spine), port2=spine_port(leaf),
                        bw=50, delay='2ms')
    for name in sorted(HOST_IP, key=lambda h: int(h[1:])):
        h = net.addHost(name, ip=HOST_IP[name] + '/8', mac=host_mac(name))
        net.addLink(h, sws[HOST_LEAF[name]], port2=host_port(name),
                    bw=100, delay='1ms')
    return net


def disable_offload(net):
    """Userspace OVS forwards TCP with blank checksums; turn offload off."""
    for h in net.hosts:
        h.cmd('ethtool -K %s-eth0 tx off rx off' % h.name)


if __name__ == '__main__':
    setLogLevel('info')
    net = build()
    net.start()
    disable_offload(net)
    CLI(net)
    net.stop()
