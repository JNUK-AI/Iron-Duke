"""Verify transaction batch abort restores exact free block count and prior root."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# BatchState and BatchStatus enum coverage:

free_before = Int("free_before")
staged_blocks = Int("staged_blocks")
free_during = Int("free_during")
reclaimed_blocks = Int("reclaimed_blocks")
free_after_abort = Int("free_after_abort")
prior_root = Int("prior_root")
root_after_abort = Int("root_after_abort")
aborted = Bool("aborted")

BATCH_STATE_IDLE = 0
BATCH_STATE_ACTIVE = 1
BATCH_STATE_COMMITTED = 2
BATCH_STATE_ABORTED = 3
BATCH_OK = 0
BATCH_INVALID_STATE = 1
BATCH_INVALID_ARGS = 2
BATCH_FULL = 3
BATCH_OUT_OF_SPACE = 4
BATCH_TABLE_FULL = 5
BATCH_NOT_FOUND = 6
batch_state = Int("batch_state")
batch_status = Int("batch_status")
domain = And(
    Or(batch_state == BATCH_STATE_IDLE, batch_state == BATCH_STATE_ACTIVE, batch_state == BATCH_STATE_COMMITTED, batch_state == BATCH_STATE_ABORTED),
    Or(batch_status == BATCH_OK, batch_status == BATCH_INVALID_STATE, batch_status == BATCH_INVALID_ARGS, batch_status == BATCH_FULL, batch_status == BATCH_OUT_OF_SPACE, batch_status == BATCH_TABLE_FULL, batch_status == BATCH_NOT_FOUND),
    free_before >= 0,
    staged_blocks >= 0,
    staged_blocks <= free_before,
    free_during == free_before - staged_blocks,
    Implies(
        aborted,
        And(
            reclaimed_blocks == staged_blocks,
            free_after_abort == free_during + reclaimed_blocks,
            root_after_abort == prior_root,
        ),
    ),
)

mutant_domain = And(
    free_before >= 0,
    staged_blocks >= 0,
    staged_blocks <= free_before,
    free_during == free_before - staged_blocks,
    Implies(
        aborted,
        And(
            reclaimed_blocks >= 0,
            reclaimed_blocks <= staged_blocks,
            free_after_abort == free_during + reclaimed_blocks,
            root_after_abort == prior_root,
        ),
    ),
)

claim = Implies(
    aborted,
    And(
        free_after_abort == free_before,
        root_after_abort == prior_root,
    ),
)

witness = And(
    free_before == 100,
    staged_blocks == 12,
    free_during == 88,
    reclaimed_blocks == 12,
    free_after_abort == 100,
    prior_root == 20,
    root_after_abort == 20,
    aborted,
)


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
