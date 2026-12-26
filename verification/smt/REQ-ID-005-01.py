"""Verify capability badge delegation narrows rights monotonically inside the same scope."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, sat, unsat

parent_rights = BitVec("parent_rights", 32)
child_rights = BitVec("child_rights", 32)
parent_subvol = BitVec("parent_subvol", 64)
child_subvol = BitVec("child_subvol", 64)
delegated = Bool("delegated")

domain = Implies(
    delegated,
    And(
        parent_subvol != BitVecVal(0, 64),
        child_subvol == parent_subvol,
        (child_rights & (~parent_rights)) == BitVecVal(0, 32),
    ),
)

mutant_domain = Implies(
    delegated,
    And(
        parent_subvol != BitVecVal(0, 64),
        child_subvol == parent_subvol,
    ),
)

claim = Implies(
    delegated,
    And(
        child_subvol == parent_subvol,
        (child_rights | parent_rights) == parent_rights,
    ),
)

witness = And(
    delegated,
    parent_rights == BitVecVal(0x07, 32),
    child_rights == BitVecVal(0x03, 32),
    parent_subvol == BitVecVal(1, 64),
    child_subvol == BitVecVal(1, 64),
)


def main() -> None:
    """Execute soundness, witness, and relaxed mutant checks under Z3."""
    checks = (
        ("counterexample", domain, Not(claim), unsat),
        ("witness", domain, And(claim, witness), sat),
        ("mutant_breaks_claim", mutant_domain, Not(claim), sat),
        ("mutant_feasible", mutant_domain, claim, sat),
    )
    for name, active_domain, expr, expected in checks:
        solver = Solver()
        solver.add(active_domain, expr)
        actual = solver.check()
        if actual != expected:
            raise RuntimeError(f"{name}: expected {expected}, got {actual}")


if __name__ == "__main__":
    main()
