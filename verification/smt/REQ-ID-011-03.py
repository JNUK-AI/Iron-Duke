"""Verify Boot Environment priority selects Trial, Active, Fallback, or halts cleanly."""

from z3 import And, Bool, If, Int, Not, Or, Solver, sat, unsat

ROLE_NONE = 0
ROLE_TRIAL = 1
ROLE_ACTIVE = 2
ROLE_FALLBACK = 3

trial_armed = Bool("trial_armed")
trial_ok = Bool("trial_ok")
active_ok = Bool("active_ok")
fallback_ok = Bool("fallback_ok")
chosen = Int("chosen")
trial_after = Bool("trial_after")

domain = And(
    chosen == If(
        And(trial_armed, trial_ok),
        ROLE_TRIAL,
        If(active_ok, ROLE_ACTIVE, If(fallback_ok, ROLE_FALLBACK, ROLE_NONE)),
    ),
    trial_after == False,
)

claim = And(
    Or(chosen == ROLE_NONE, chosen == ROLE_TRIAL, chosen == ROLE_ACTIVE, chosen == ROLE_FALLBACK),
    Not(trial_after),
    (chosen == ROLE_NONE) == And(Not(And(trial_armed, trial_ok)), Not(active_ok), Not(fallback_ok)),
)

witness = And(trial_armed, Not(trial_ok), Not(active_ok), fallback_ok, chosen == ROLE_FALLBACK)
mutant = And(trial_armed, Not(trial_ok), Not(active_ok), fallback_ok, chosen == ROLE_TRIAL)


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
