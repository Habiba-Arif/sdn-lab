"""Adds branch B6 (site 16) to the Phase 3 branch rules. Pure Python:
safe to import from the controller and from test scripts."""
import branch_rules

branch_rules.BRANCH_SITES[16] = 'B6'
for _ip in ('10.16.10.11', '10.16.30.11'):
    if _ip not in branch_rules.ALL_HOSTS:
        branch_rules.ALL_HOSTS.append(_ip)
