"""Bank SDN topology (Phase 0 baseline). Loop-free: core switch + 4 sites.

            c0 (Ryu 127.0.0.1:6633)
                     |
                    s1 (core / backbone)
        +-----+------+------+
        s2    s3     s4     s5
       (HQ)  (DC)    (B1)   (B2)

Usage: sudo python3 bank_topo.py
"""
from functools import partial

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

# name: (ip, switch, description)
HOSTS = {
    'h1': ('10.1.20.11',  's2', 'HQ staff'),
    'h2': ('10.2.40.11',  's3', 'DC payment server'),
    'h3': ('10.2.50.11',  's3', 'DC remittance gateway'),
    'h4': ('10.11.10.11', 's4', 'B1 ATM'),
    'h5': ('10.11.30.11', 's4', 'B1 guest'),
    'h6': ('10.11.50.11', 's4', 'B1 remittance terminal'),
    'h7': ('10.12.10.11', 's5', 'B2 ATM'),
    'h8': ('10.12.30.11', 's5', 'B2 guest'),
}
BACKBONE = {'s2': '5ms', 's3': '5ms', 's4': '10ms', 's5': '10ms'}


def build():
    sw = partial(OVSSwitch, datapath='user', protocols='OpenFlow13')
    net = Mininet(switch=sw, link=TCLink, autoSetMacs=True,
                  controller=None)
    net.addController('c0', controller=RemoteController,
                      ip='127.0.0.1', port=6633)

    core = net.addSwitch('s1')
    switches = {'s1': core}
    for name, delay in BACKBONE.items():
        switches[name] = net.addSwitch(name)
        net.addLink(core, switches[name], bw=100, delay=delay)

    for name, (ip, sname, _desc) in HOSTS.items():
        h = net.addHost(name, ip=ip + '/8')
        net.addLink(h, switches[sname], bw=100, delay='1ms')
    return net


def disable_offload(net):
    """Userspace OVS forwards TCP with blank checksums; turn offload off.
    Without this, TCP (iperf, curl, HTTPS) fails while ping still works."""
    for h in net.hosts:
        h.cmd('ethtool -K %s-eth0 tx off rx off' % h.name)


if __name__ == '__main__':
    setLogLevel('info')
    net = build()
    net.start()
    disable_offload(net)
    CLI(net)
    net.stop()
