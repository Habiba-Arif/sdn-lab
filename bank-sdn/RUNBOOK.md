# Migration Runbook: multi-branch bank SDN (emulated)

Each phase: purpose, commands, exit criteria, rollback, evidence.
Every phase is a separate git commit, so any phase can be restored with git.

## Before every session
- Start Open vSwitch: `../setup.sh` (from `bank-sdn/`), then check `pgrep -a ovs-vswitchd`.
- Activate Ryu: `source ~/ryu-lab/ryu-venv/bin/activate`.
- Order: `sudo mn -c` first, then start Ryu, then the topology.
  `mn -c` kills Ryu, so never run it while Ryu is up.
- Every topology calls `disable_offload()`. Without it, TCP fails on the userspace switch.

## Phase 0: baseline
- Controller: `ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13`
- Run: `sudo python3 baseline.py`
- Exit: 0% dropped; `results/baseline.txt` saved.
- Rollback: not required.

## Phase 1: SDN data center
- Controller: `bank_controller.py`. Test: `phase1_test.py` (results/phase1.txt).
- Exit: DC hosts reach HQ and branches; latency and throughput match Phase 0.
- Rollback: run `ryu.app.simple_switch_13` instead.

## Phase 2: segmentation and remittance
- Controller: `bank_policy.py`. Test: `phase2_test.py` (results/phase2.txt).
- Exit: every allowed path works, every blocked path fails (Guest to Payment 0 packets).
- Rollback: run `bank_controller.py` (removes the policy tables).

## Phase 3: branches
- Controller: `bank_branches.py`, topology `bank_topo_p3.py`, switch with `branches.json`.
- Onboard a branch: add its name to `branches.json` (applied within 2 s).
- Exit: each onboarded branch passes the connectivity and isolation tests (results/phase3.txt).
- Rollback: remove the branch from `branches.json`.

## Phase 4: traffic engineering
- Controller: `bank_ecmp.py`, topology `bank_topo_p4.py`, switch with `ecmp.json`.
- Exit: load shared across both spines; failover times recorded (results/phase4.txt).
- Rollback: set `{"mode": "single"}` in `ecmp.json` (ECMP off).

## Phase 5: security
- Controller: `bank_security.py`, config `security.json`, log `audit.log`.
- Exit: spoofing, scan and flood handled; quarantines lift; audit log written (results/phase5.txt).
- Rollback: run `bank_ecmp.py` (wipes all tables on reconnect), or set `guest_limit_kbps` to 0.

## Phase 6: evaluation
- Evidence: `sudo python3 phase6_evidence.py` with `bank_security.py` running.
- B6 onboarding: `sudo python3 phase6_b6.py` with `bank_branches_b6.py` running.
- Rollback test: `sudo python3 phase6_evidence.py rollback` with `bank_ecmp.py` running.
