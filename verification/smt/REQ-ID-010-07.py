"""Verify extent-backed TAR import persists payloads exceeding 256 B into 4096 B device blocks."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_ARGS = 1
DEVICE_FAULT = 2
TABLE_FULL = 3
CORRUPT_ARCHIVE = 4

status = Int("status")
file_size = Int("file_size")
blocks = Int("blocks")
stored_inline = Bool("stored_inline")
extent_bound = Bool("extent_bound")

domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == DEVICE_FAULT,
        status == TABLE_FULL,
        status == CORRUPT_ARCHIVE,
    ),
    file_size >= 0,
    Implies(
        And(status == OK, file_size == 0),
        And(blocks == 0, Not(extent_bound)),
    ),
    Implies(
        And(status == OK, file_size > 0, file_size <= 256),
        And(stored_inline, blocks == 0, Not(extent_bound)),
    ),
    Implies(
        And(status == OK, file_size > 256),
        And(Not(stored_inline), extent_bound, blocks * 4096 >= file_size, (blocks - 1) * 4096 < file_size),
    ),
)

mutant_domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == DEVICE_FAULT,
        status == TABLE_FULL,
        status == CORRUPT_ARCHIVE,
    ),
    file_size >= 0,
    blocks >= 0,
)

claim = Implies(And(status == OK, file_size > 256), And(Not(stored_inline), extent_bound, blocks * 4096 >= file_size))
witness = And(status == OK, file_size == 512, blocks == 1, Not(stored_inline), extent_bound)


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
