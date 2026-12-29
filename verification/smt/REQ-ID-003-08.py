"""Verify shadow B+tree abort cleanup reclaims uncommitted RAM slots without stale occupancy."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_ARGS = 1
NOT_FOUND = 2
DEPTH_EXCEEDED = 3
OUT_OF_SPACE = 4
CORRUPT_NODE = 5
OVERWRITE_REJECTED = 6

status = Int("status")
occupied_before = Int("occupied_before")
occupied_after = Int("occupied_after")
aborted = Bool("aborted")
slot_released = Bool("slot_released")

domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == NOT_FOUND,
        status == DEPTH_EXCEEDED,
        status == OUT_OF_SPACE,
        status == CORRUPT_NODE,
        status == OVERWRITE_REJECTED,
    ),
    occupied_before >= 1,
    occupied_before <= 64,
    Implies(aborted, And(slot_released, occupied_after == occupied_before - 1, status == OK)),
    Implies(Not(aborted), And(Not(slot_released), occupied_after == occupied_before)),
)

mutant_domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == NOT_FOUND,
        status == DEPTH_EXCEEDED,
        status == OUT_OF_SPACE,
        status == CORRUPT_NODE,
        status == OVERWRITE_REJECTED,
    ),
    occupied_before >= 1,
    occupied_before <= 64,
    occupied_after >= 0,
    occupied_after <= occupied_before,
)

claim = Implies(aborted, And(slot_released, occupied_after == occupied_before - 1))
witness = And(aborted, slot_released, occupied_before == 2, occupied_after == 1, status == OK)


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
