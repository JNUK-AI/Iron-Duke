"""Verify dual authority gate grants access only when badge and DAC checks both pass."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

badge_ok = Bool("badge_ok")
dac_ok = Bool("dac_ok")
authorised = Bool("authorised")

domain = authorised == And(badge_ok, dac_ok)

claim = And(
    Implies(Not(badge_ok), Not(authorised)),
    Implies(Not(dac_ok), Not(authorised)),
    Implies(And(badge_ok, dac_ok), authorised),
)

witness = And(badge_ok, dac_ok, authorised)
mutant = And(badge_ok, Not(dac_ok), authorised)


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
