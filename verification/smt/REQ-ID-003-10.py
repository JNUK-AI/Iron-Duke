"""Verify deleted snapshot roots are removed cleanly from shadow B+tree-backed root storage."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_ARGS = 1
NOT_FOUND = 2
READ_ONLY_VIOLATION = 3
TABLE_FULL = 4

status = Int("status")
subvol_id = Int("subvol_id")
present_before = Bool("present_before")
present_after = Bool("present_after")
shadow_removed = Bool("shadow_removed")

domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == NOT_FOUND,
        status == READ_ONLY_VIOLATION,
        status == TABLE_FULL,
    ),
    subvol_id >= 0,
    Implies(subvol_id == 0, And(status == INVALID_ARGS, present_after == present_before, Not(shadow_removed))),
    Implies(
        And(subvol_id > 0, Not(present_before)),
        And(status == NOT_FOUND, Not(present_after), Not(shadow_removed)),
    ),
    Implies(
        And(subvol_id > 0, present_before),
        And(status == OK, Not(present_after), shadow_removed),
    ),
)

mutant_domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == NOT_FOUND,
        status == READ_ONLY_VIOLATION,
        status == TABLE_FULL,
    ),
    subvol_id >= 0,
)

claim = Implies(And(subvol_id > 0, present_before, status == OK), And(Not(present_after), shadow_removed))
witness = And(subvol_id == 2, present_before, Not(present_after), shadow_removed, status == OK)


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
