"""Verify workspace commit aborts fail-closed when live target path digests diverged."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, sat, unsat

base_digest = BitVec("base_digest", 256)
live_digest = BitVec("live_digest", 256)
committed = Bool("committed")
conflict_reported = Bool("conflict_reported")
root_changed = Bool("root_changed")

domain = And(
    conflict_reported == (base_digest != live_digest),
    Implies(conflict_reported, And(Not(committed), Not(root_changed))),
)

mutant_domain = And(
    conflict_reported == (base_digest != live_digest),
    Implies(conflict_reported, Not(root_changed)),
)

claim = Implies(base_digest != live_digest, And(conflict_reported, Not(committed), Not(root_changed)))

witness = And(
    base_digest == BitVecVal(0xAA, 256),
    live_digest == BitVecVal(0xBB, 256),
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
