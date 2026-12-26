"""Verify snapshot deletion fails closed when dependent clones or boot pins remain active."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, UGT, sat, unsat

dep_clones = BitVec("dep_clones", 32)
boot_pinned = Bool("boot_pinned")
deleted = Bool("deleted")

domain = Implies(
    deleted,
    And(dep_clones == BitVecVal(0, 32), Not(boot_pinned)),
)

mutant_domain = Implies(deleted, Not(boot_pinned))

claim = And(
    Implies(UGT(dep_clones, BitVecVal(0, 32)), Not(deleted)),
    Implies(boot_pinned, Not(deleted)),
)

witness = And(dep_clones == BitVecVal(0, 32), Not(boot_pinned), deleted)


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
