"""Verify TAR header validation rejects invalid octal sizes, absolute paths, and oversized inline files."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_ARGS = 1
DEVICE_FAULT = 2
TABLE_FULL = 3
CORRUPT_ARCHIVE = 4

status = Int("status")
file_size = Int("file_size")
is_absolute = Bool("is_absolute")
valid_octal = Bool("valid_octal")
step_fits = Bool("step_fits")
header_ok = Bool("header_ok")

domain = And(
    Or(
        status == OK,
        status == INVALID_ARGS,
        status == DEVICE_FAULT,
        status == TABLE_FULL,
        status == CORRUPT_ARCHIVE,
    ),
    file_size >= 0,
    header_ok == And(Not(is_absolute), valid_octal, step_fits),
    Implies(Not(header_ok), status == CORRUPT_ARCHIVE),
    Implies(And(header_ok, file_size > 256), status == INVALID_ARGS),
    Implies(And(header_ok, file_size <= 256), status == OK),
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
    header_ok == And(Not(is_absolute), valid_octal, step_fits),
)

claim = Implies(status == OK, And(Not(is_absolute), valid_octal, step_fits, file_size <= 256))
witness = And(Not(is_absolute), valid_octal, step_fits, header_ok, file_size == 128, status == OK)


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
