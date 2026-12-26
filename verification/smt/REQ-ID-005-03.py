"""Verify dual authority gate grants access only when badge and DAC checks both pass."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

badge_ok = Bool("badge_ok")
dac_ok = Bool("dac_ok")
authorised = Bool("authorised")

domain = authorised == And(badge_ok, dac_ok)
mutant_domain = authorised == badge_ok

claim = And(
    Implies(Not(badge_ok), Not(authorised)),
    Implies(Not(dac_ok), Not(authorised)),
    Implies(And(badge_ok, dac_ok), authorised),
)

witness = And(badge_ok, dac_ok, authorised)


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
