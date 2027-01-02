"""Verify portal subvolume restoration across parent directory steps and cycle rejection."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_PATH = 1
NAME_TOO_LONG = 2
NOT_FOUND = 3
NOT_DIRECTORY = 4
SYMLINK_LOOP = 5
PATH_TOO_LONG = 6

status = Int("status")
cur_sub_before = Int("cur_sub_before")
saved_sub = Int("saved_sub")
cur_sub_after = Int("cur_sub_after")
depth_before = Int("depth_before")
depth_after = Int("depth_after")
root_sub = Int("root_sub")
on_portal_at_limit = Bool("on_portal_at_limit")

status_domain = Or(
    status == OK,
    status == INVALID_PATH,
    status == NAME_TOO_LONG,
    status == NOT_FOUND,
    status == NOT_DIRECTORY,
    status == SYMLINK_LOOP,
    status == PATH_TOO_LONG,
)

domain = And(
    status_domain,
    cur_sub_before >= 1,
    saved_sub >= 1,
    root_sub >= 1,
    depth_before >= 0,
    depth_before <= 64,
    Implies(
        depth_before > 0,
        And(depth_after == depth_before - 1, cur_sub_after == saved_sub),
    ),
    Implies(
        depth_before == 0,
        And(depth_after == 0, cur_sub_after == root_sub),
    ),
    Implies(on_portal_at_limit, status == SYMLINK_LOOP),
)

mutant_domain = And(
    status_domain,
    cur_sub_before >= 1,
    saved_sub >= 1,
    root_sub >= 1,
    depth_before >= 0,
    depth_before <= 64,
    Implies(depth_before > 0, And(depth_after == depth_before - 1, cur_sub_after == cur_sub_before)),
    Implies(depth_before == 0, And(depth_after == 0, cur_sub_after == cur_sub_before)),
)

claim = And(
    Implies(depth_before > 0, cur_sub_after == saved_sub),
    Implies(depth_before == 0, cur_sub_after == root_sub),
    Implies(on_portal_at_limit, status == SYMLINK_LOOP),
)

witness = And(
    cur_sub_before == 2,
    saved_sub == 1,
    root_sub == 1,
    depth_before == 1,
    depth_after == 0,
    cur_sub_after == 1,
    on_portal_at_limit,
    status == SYMLINK_LOOP,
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
