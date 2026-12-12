# Multi-branch bank SDN (scaled-down emulation)

Mininet + Open vSwitch (userspace datapath) + Ryu, OpenFlow 1.3.
Built phase by phase from a legacy-network baseline to a segmented, resilient,
monitored SDN fabric. See RUNBOOK.md for how to run each phase.

## Files by phase
- Phase 0: bank_topo.py, baseline.py, addressing_plan.md
- Phase 1: bank_controller.py, phase1_test.py
- Phase 2: policy_rules.py, bank_policy.py, phase2_test.py
- Phase 3: branch_rules.py, bank_topo_p3.py, bank_branches.py, branches.json, phase3_test.py
- Phase 4: fabric.py, bank_topo_p4.py, bank_ecmp.py, ecmp.json, phase4_test.py
- Phase 5: bank_security.py, scan_sim.py, security.json, phase5_test.py, audit.log
- Phase 6: phase6_evidence.py, bank_topo_p6.py, branch_rules_b6.py, bank_branches_b6.py, phase6_b6.py
- Results: results/*.txt and results/*.pcap

## Differences from the original proposal
- ONOS is replaced by Ryu, and Containernet by Mininet (a Codespace cannot run ONOS or Docker).
- FRR, BGP and MPLS are not emulated. The Phase 0 baseline is a flat learning-switch network.
- VXLAN is not used. Segments are enforced with IP-based OpenFlow rules; VLAN and VNI numbers are documented in the addressing plan.
- VPLS is replaced by a controller-managed Layer 2 fabric with per-branch onboarding.
- Failover times are estimated from lost pings (1 lost ping = 20 ms).
- The manual-rollout comparison for B6 is an assumption and not a measurement.
