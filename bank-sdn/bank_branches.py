"""Bank SDN controller (Phase 3): branch onboarding on top of the policy.

branches.json lists the branches onboarded to the SDN fabric. Hosts of
every other branch are cut off with priority-120 drop rules in table 0
(above the Phase 2 policy rules). The file is re-read every 2 seconds,
so onboarding or rolling back a branch needs no controller restart.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                    MAIN_DISPATCHER, set_ev_cls)
from ryu.lib import hub

import bank_controller
import bank_policy
from bank_policy import ACL_TABLE, BankPolicy
from branch_rules import ALL_HOSTS, branch_of

# Phase 3 has more hosts and switches than Phase 2
bank_policy.KNOWN_HOSTS = ALL_HOSTS
bank_controller.ROLES.update({6: 'B3', 7: 'B4', 8: 'B5'})

BRANCH_FILE = os.path.join(HERE, 'branches.json')
GATE_PRIORITY = 120


class BankBranches(BankPolicy):
    def __init__(self, *args, **kwargs):
        super(BankBranches, self).__init__(*args, **kwargs)
        self.gate_dps = {}
        self.enabled = set()
        hub.spawn(self._watch_branches)

    def _read_branches(self):
        try:
            with open(BRANCH_FILE) as f:
                data = json.load(f)
            return set(data.get('enabled', []))
        except Exception as e:
            self.logger.warning('Could not read branches.json: %s', e)
            return self.enabled

    @staticmethod
    def _gated(enabled):
        """IPs of hosts whose branch is NOT onboarded."""
        return [ip for ip in ALL_HOSTS
                if branch_of(ip) and branch_of(ip) not in enabled]

    def _gate_rule(self, dp, ip, delete=False):
        parser = dp.ofproto_parser
        ofp = dp.ofproto
        for field in ('ipv4_src', 'ipv4_dst'):
            match = parser.OFPMatch(eth_type=0x0800, **{field: ip})
            if delete:
                mod = parser.OFPFlowMod(
                    datapath=dp, table_id=ACL_TABLE,
                    command=ofp.OFPFC_DELETE_STRICT,
                    out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                    priority=GATE_PRIORITY, match=match)
            else:
                mod = parser.OFPFlowMod(
                    datapath=dp, table_id=ACL_TABLE,
                    priority=GATE_PRIORITY, match=match,
                    instructions=[])          # no actions = drop
            dp.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def branches_switch_connected(self, ev):
        dp = ev.msg.datapath
        self.gate_dps[dp.id] = dp
        self.enabled = self._read_branches()
        gated = self._gated(self.enabled)
        for ip in gated:
            self._gate_rule(dp, ip)
        self.logger.info('BRANCH: dpid=%s gating %d hosts, enabled=%s',
                         dp.id, len(gated), sorted(self.enabled))

    @set_ev_cls(ofp_event.EventOFPStateChange,
                [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def branches_state_change(self, ev):
        if ev.state == DEAD_DISPATCHER:
            self.gate_dps.pop(ev.datapath.id, None)

    def _watch_branches(self):
        while True:
            hub.sleep(2)
            new = self._read_branches()
            if new == self.enabled:
                continue
            old_g = set(self._gated(self.enabled))
            new_g = set(self._gated(new))
            for dp in list(self.gate_dps.values()):
                for ip in old_g - new_g:
                    self._gate_rule(dp, ip, delete=True)
                for ip in new_g - old_g:
                    self._gate_rule(dp, ip)
            self.logger.info('BRANCH: enabled set changed %s -> %s',
                             sorted(self.enabled), sorted(new))
            self.enabled = new
