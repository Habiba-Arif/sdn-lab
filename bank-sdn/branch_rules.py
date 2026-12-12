"""Branch onboarding logic (pure Python, no Ryu/Mininet imports)."""
from policy_rules import verdict

BRANCH_SITES = {11: 'B1', 12: 'B2', 13: 'B3', 14: 'B4', 15: 'B5'}

ALL_HOSTS = ['10.1.20.11', '10.2.40.11', '10.2.50.11',
             '10.11.10.11', '10.11.30.11', '10.11.50.11',
             '10.12.10.11', '10.12.30.11',
             '10.13.10.11', '10.13.30.11',
             '10.14.10.11', '10.14.30.11',
             '10.15.10.11', '10.15.30.11']


def branch_of(ip):
    """Return 'B1'..'B5' for branch hosts, None for HQ and DC."""
    return BRANCH_SITES.get(int(ip.split('.')[1]))


def is_enabled(ip, enabled):
    b = branch_of(ip)
    return b is None or b in enabled


def expect_icmp(a, b, enabled):
    """Ping a -> b works only if the Phase 2 policy allows it AND both
    ends are at HQ/DC or at an onboarded branch."""
    return (verdict(a, b) == 'allow'
            and is_enabled(a, enabled) and is_enabled(b, enabled))


def expect_tcp443(a, b, enabled):
    return (verdict(a, b) in ('allow', 'tcp443')
            and is_enabled(a, enabled) and is_enabled(b, enabled))
