"""Bank SDN topology for Phase 3: HQ, DC and five branches (B1-B5).

                     c0 (Ryu 127.0.0.1:6633)
                              |
                             s1 (core)
      +-----+-----+-----+-----+-----+-----+
      s2    s3    s4    s5    s6    s7    s8
     (HQ)  (DC)  (B1)  (B2)  (B3)  (B4)  (B5)

Usage: sudo python3 bank_topo_p3.py
"""
from functools import partial

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

from bank_topo import BACKBONE as BASE_BACKBONE
from bank_topo import HOSTS as BASE_HOSTS
from bank_topo import disable_offload

HOSTS = dict(BASE_HOSTS)
HOSTS.update({
    'h9':  ('10.13.10.11', 's6', 'B3 ATM'),
    'h10': ('10.13.30.11', 's6', 'B3 guest'),
    'h11': ('10.14.10.11', 's7', 'B4 ATM'),
    'h12': ('10.14.30.11', 's7', 'B4 guest'),
    'h13': ('10.15.10.11', 's8', 'B5 ATM'),
    'h14': ('10.15.30.11', 's8', 'B5 guest'),
})
BACKBONE = dict(BASE_BACKBONE)
BACKBONE.update({'s6': '10ms', 's7': '10ms', 's8': '10ms'})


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


if __name__ == '__main__':
    setLogLevel('info')
    net = build()
    net.start()
    disable_offload(net)
    CLI(net)
    net.stop()
