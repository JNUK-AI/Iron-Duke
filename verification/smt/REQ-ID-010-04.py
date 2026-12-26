"""Verify exit code classifier maps all outcomes strictly into 0..4."""

from z3 import And, Implies, Int, Not, Solver, sat, unsat

outcome = Int("outcome")
exit_code = Int("exit_code")

domain = And(
    outcome >= 0,
    outcome <= 4,
    exit_code == outcome,
)

mutant_domain = And(
    outcome >= 0,
    outcome <= 4,
    exit_code == outcome + 1,
)

claim = And(exit_code >= 0, exit_code <= 4, Implies(outcome == 0, exit_code == 0))

witness = And(outcome == 2, exit_code == 2)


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
