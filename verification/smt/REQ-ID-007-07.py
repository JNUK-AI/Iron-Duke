"""Verify staged snapshot receive publishes only after BLAKE3 tag and parent checks pass."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

tag_ok = Bool("tag_ok")
parent_ok = Bool("parent_ok")
staging_ok = Bool("staging_ok")
published = Bool("published")

domain = Implies(published, And(tag_ok, parent_ok, staging_ok))
mutant_domain = Implies(published, And(parent_ok, staging_ok))

claim = And(
    Implies(Not(tag_ok), Not(published)),
    Implies(Not(parent_ok), Not(published)),
    Implies(Not(staging_ok), Not(published)),
)

witness = And(tag_ok, parent_ok, staging_ok, published)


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
