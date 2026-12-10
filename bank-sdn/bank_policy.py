"""Bank SDN controller (Phase 2): segmentation + remittance policy.

Pipeline: table 0 = access control (drop rules / allow exceptions)
          table 1 = learning switch (inherited behaviour)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, set_ev_cls

from bank_controller import BankController
from policy_rules import KNOWN_HOSTS, is_gateway, verdict

ACL_TABLE = 0
FWD_TABLE = 1
DROP_PRIORITY = 100
ALLOW_PRIORITY = 110


class BankPolicy(BankController):
    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        """Learning-switch flows (and its table-miss) go to table 1."""
        ofp = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS,
                                             actions)]
        kwargs = dict(datapath=datapath, table_id=FWD_TABLE,
                      priority=priority, match=match, instructions=inst)
        if buffer_id:
            kwargs['buffer_id'] = buffer_id
        datapath.send_msg(parser.OFPFlowMod(**kwargs))

    def _acl_flow(self, dp, priority, match, goto=False):
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionGotoTable(FWD_TABLE)] if goto else []
        dp.send_msg(parser.OFPFlowMod(datapath=dp, table_id=ACL_TABLE,
                                      priority=priority, match=match,
                                      instructions=inst))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def policy_switch_connected(self, ev):
        dp = ev.msg.datapath
        parser = dp.ofproto_parser
        # table-miss of table 0: everything not matched goes to table 1
        self._acl_flow(dp, 0, parser.OFPMatch(), goto=True)

        n = {'allow': 0, 'deny': 0, 'tcp443': 0}
        for a in KNOWN_HOSTS:
            for b in KNOWN_HOSTS:
                if a == b:
                    continue
                v = verdict(a, b)
                n[v] += 1
                if v == 'allow':
                    continue
                base = dict(eth_type=0x0800, ipv4_src=a, ipv4_dst=b)
                # drop all IP traffic for this ordered pair (no instructions)
                self._acl_flow(dp, DROP_PRIORITY, parser.OFPMatch(**base))
                if v == 'tcp443':
                    port = ({'tcp_dst': 443} if is_gateway(b)
                            else {'tcp_src': 443})
                    m = dict(base, ip_proto=6, **port)
                    self._acl_flow(dp, ALLOW_PRIORITY,
                                   parser.OFPMatch(**m), goto=True)
        self.logger.info(
            'POLICY: dpid=%s table 0 loaded: %d drop rules, '
            '%d allow exceptions, %d pairs forwarded normally',
            dp.id, n['deny'] + n['tcp443'], n['tcp443'], n['allow'])
