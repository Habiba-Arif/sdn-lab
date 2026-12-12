"""Phase 3 topology plus branch B6 (switch s9, hosts h15 ATM, h16 guest).

Usage: sudo python3 bank_topo_p6.py
"""
from mininet.cli import CLI
from mininet.log import setLogLevel

import bank_topo_p3 as p3

p3.HOSTS.update({
    'h15': ('10.16.10.11', 's9', 'B6 ATM'),
    'h16': ('10.16.30.11', 's9', 'B6 guest'),
})
p3.BACKBONE['s9'] = '10ms'

build = p3.build
disable_offload = p3.disable_offload

if __name__ == '__main__':
    setLogLevel('info')
    net = build()
    net.start()
    disable_offload(net)
    CLI(net)
    net.stop()
