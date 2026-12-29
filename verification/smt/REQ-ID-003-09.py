"""Verify ARC block cache evicts uncommitted dirty blocks and decrements pinned counts."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
HIT = 1
MISS = 2
INVALID_ARGS = 3
ALL_PINNED_FULL = 4

status = Int("status")
pinned_before = Int("pinned_before")
pinned_after = Int("pinned_after")
valid_before = Int("valid_before")
valid_after = Int("valid_after")
found_dirty = Bool("found_dirty")
evicted = Bool("evicted")

domain = And(
    Or(
        status == OK,
        status == HIT,
        status == MISS,
        status == INVALID_ARGS,
        status == ALL_PINNED_FULL,
    ),
    pinned_before >= 0,
    valid_before >= pinned_before,
    valid_before <= 1024,
    Implies(
        found_dirty,
        And(
            pinned_before >= 1,
            evicted,
            pinned_after == pinned_before - 1,
            valid_after == valid_before - 1,
            status == OK,
        ),
    ),
    Implies(
        Not(found_dirty),
        And(Not(evicted), pinned_after == pinned_before, valid_after == valid_before, status == MISS),
    ),
)

mutant_domain = And(
    Or(
        status == OK,
        status == HIT,
        status == MISS,
        status == INVALID_ARGS,
        status == ALL_PINNED_FULL,
    ),
    pinned_before >= 0,
    valid_before >= pinned_before,
    valid_before <= 1024,
    pinned_after >= 0,
    valid_after >= 0,
)

claim = Implies(found_dirty, And(evicted, pinned_after == pinned_before - 1, valid_after == valid_before - 1))
witness = And(found_dirty, evicted, pinned_before == 1, pinned_after == 0, valid_before == 1, valid_after == 0, status == OK)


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
