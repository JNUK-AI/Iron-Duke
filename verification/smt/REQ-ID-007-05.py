"""Verify agent branches require valid write badges and discards leave base roots intact."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, sat, unsat

badge_ok = Bool("badge_ok")
spawned = Bool("spawned")
discarded = Bool("discarded")
base_before = BitVec("base_before", 64)
base_after = BitVec("base_after", 64)

domain = And(
    Implies(spawned, badge_ok),
    Implies(discarded, base_after == base_before),
)

mutant_domain = Implies(discarded, base_after == base_before)

claim = And(
    Implies(Not(badge_ok), Not(spawned)),
    Implies(discarded, base_after == base_before),
)

witness = And(
    badge_ok,
    spawned,
    discarded,
    base_before == BitVecVal(18, 64),
    base_after == BitVecVal(18, 64),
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
