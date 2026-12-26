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
        parent_rights != BitVecVal(0, 32),
        child_rights != BitVecVal(0, 32),
        (child_rights & (~parent_rights)) == BitVecVal(0, 32),
        child_subvol == parent_subvol,
    ),
)

claim = Implies(
    delegated,
    And(
        (child_rights | parent_rights) == parent_rights,
        child_subvol == parent_subvol,
    ),
)

witness = And(
    delegated,
    parent_rights == BitVecVal(0x07, 32),
    child_rights == BitVecVal(0x03, 32),
    parent_subvol == BitVecVal(1, 64),
    child_subvol == BitVecVal(1, 64),
)
mutant = And(delegated, (child_rights & (~parent_rights)) != BitVecVal(0, 32))


def main() -> None:
    """Execute soundness, witness, and mutant checks under Z3."""
    for name, expr, expected in (
        ("counterexample", Not(claim), unsat),
        ("witness", And(claim, witness), sat),
        ("mutant", And(claim, Not(mutant)), sat),
    ):
        solver = Solver()
        solver.add(domain, expr)
        actual = solver.check()
        if actual != expected:
            raise RuntimeError(f"{name}: expected {expected}, got {actual}")


if __name__ == "__main__":
    main()
