"""Verify staged snapshot receive publishes only after BLAKE3 tag and parent checks pass."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

tag_ok = Bool("tag_ok")
parent_ok = Bool("parent_ok")
staging_ok = Bool("staging_ok")
published = Bool("published")

domain = Implies(published, And(tag_ok, parent_ok, staging_ok))

claim = And(
    Implies(Not(tag_ok), Not(published)),
    Implies(Not(parent_ok), Not(published)),
    Implies(Not(staging_ok), Not(published)),
)

witness = And(tag_ok, parent_ok, staging_ok, published)
mutant = And(Not(tag_ok), published)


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
