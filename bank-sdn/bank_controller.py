"""Bank SDN controller (Phase 1): learning switch + site/segment awareness.

Extends Ryu's simple_switch_13 (reactive MAC learning). Adds:
  - SWITCH log line when each switch connects, with its site role
  - HOST log line when a host is first seen, with its site and segment
  - self.hosts table (mac -> dpid, port, ip, site, segment) for later phases
"""
from ryu.app import simple_switch_13
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import arp, ethernet, ipv4, packet

ROLES = {1: 'core', 2: 'HQ', 3: 'DC', 4: 'B1', 5: 'B2'}
SITES = {1: 'HQ', 2: 'DC', 11: 'B1', 12: 'B2', 13: 'B3', 14: 'B4', 15: 'B5'}
SEGMENTS = {10: 'ATM', 20: 'Staff', 30: 'Guest', 40: 'Payment',
            50: 'Remittance'}
CORE_DPID = 1
UPLINK_PORT = 1   # on edge switches, port 1 faces the core


class BankController(simple_switch_13.SimpleSwitch13):
    def __init__(self, *args, **kwargs):
        super(BankController, self).__init__(*args, **kwargs)
        self.hosts = {}

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def bank_switch_connected(self, ev):
        dp = ev.msg.datapath
        self.logger.info('SWITCH: dpid=%s (%s) connected',
                         dp.id, ROLES.get(dp.id, 'unknown'))

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def bank_track_hosts(self, ev):
        msg = ev.msg
        dp = msg.datapath
        in_port = msg.match['in_port']
        # only learn host locations at the edge, on access ports
        if dp.id == CORE_DPID or in_port == UPLINK_PORT:
            return

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return

        ip = None
        a = pkt.get_protocol(arp.arp)
        if a:
            ip = a.src_ip
        else:
            i = pkt.get_protocol(ipv4.ipv4)
            if i:
                ip = i.src
        if ip is None or ip == '0.0.0.0':
            return

        entry = (dp.id, in_port, ip)
        if self.hosts.get(eth.src) == entry:
            return
        self.hosts[eth.src] = entry

        octets = ip.split('.')
        site = SITES.get(int(octets[1]), '?')
        segment = SEGMENTS.get(int(octets[2]), '?')
        self.logger.info('HOST: %s %s site=%s segment=%s on s%s port %s',
                         eth.src, ip, site, segment, dp.id, in_port)
