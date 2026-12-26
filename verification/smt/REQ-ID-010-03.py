"""Verify monochrome diagnostics never emit ANSI escape bytes (0x1B)."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

no_colour_env = Bool("no_colour_env")
no_colour_flag = Bool("no_colour_flag")
disable_colour = Bool("disable_colour")
emits_escape = Bool("emits_escape")

domain = And(
    disable_colour == (no_colour_env | no_colour_flag),
    Implies(disable_colour, Not(emits_escape)),
)

mutant_domain = And(
    disable_colour == no_colour_flag,
    Implies(disable_colour, Not(emits_escape)),
)

claim = Implies(no_colour_env | no_colour_flag, Not(emits_escape))

witness = And(no_colour_env, Not(no_colour_flag), disable_colour, Not(emits_escape))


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
