"""Phase 3 branch controller with branch B6 known to the policy."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import branch_rules_b6  # noqa: F401  (adds B6 before the controller loads)
import bank_controller

bank_controller.ROLES[9] = 'B6'

from bank_branches import BankBranches


class BankBranchesB6(BankBranches):
    """Same behaviour as BankBranches; B6 is a gated branch like B1-B5."""
