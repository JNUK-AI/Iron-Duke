"""Verify failed mutation preservation, link consistency, and orphan reclaim."""

from z3 import And, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat

# MutationStatus enum coverage:

link_before = Int("link_before")
open_before = Int("open_before")
dir_remove_ok = Bool("dir_remove_ok")
unlinked = Bool("unlinked")
closed = Bool("closed")
link_after = Int("link_after")
open_after = Int("open_after")
orphan_pending = Bool("orphan_pending")
reclaimed = Bool("reclaimed")
effective_unlink = And(unlinked, dir_remove_ok)

MUT_OK = 0
MUT_INVALID_ARGS = 1
MUT_NOT_FOUND = 2
MUT_ALREADY_EXISTS = 3
MUT_NOT_DIRECTORY = 4
MUT_NOT_EMPTY = 5
MUT_CYCLE_DETECTED = 6
MUT_TABLE_FULL = 7
MUT_STILL_OPEN = 8
mutation_status = Int("mutation_status")
domain = And(
    Or(mutation_status == 0, mutation_status == 1, mutation_status == 2, mutation_status == 3, mutation_status == 4, mutation_status == 5, mutation_status == 6, mutation_status == 7, mutation_status == 8),
    link_before >= 0,
    open_before >= 0,
    link_after == If(And(effective_unlink, link_before > 0), link_before - 1, link_before),
    open_after == If(And(closed, open_before > 0), open_before - 1, open_before),
    orphan_pending == And(link_after == 0, open_after > 0),
    reclaimed == And(link_after == 0, open_after == 0),
)

mutant_domain = And(
    link_before >= 0,
    open_before >= 0,
    link_after == If(And(unlinked, link_before > 0), link_before - 1, link_before),
    open_after == If(And(closed, open_before > 0), open_before - 1, open_before),
    orphan_pending == And(link_after == 0, open_after > 0),
    reclaimed == (link_after == 0),
)

claim = And(
    Implies(And(unlinked, Not(dir_remove_ok)), link_after == link_before),
    Implies(open_after > 0, Not(reclaimed)),
    Implies(reclaimed, link_after + open_after == 0),
    Not(And(orphan_pending, reclaimed)),
)

witness = And(
    link_before == 1,
    open_before == 1,
    dir_remove_ok,
    unlinked,
    Not(closed),
    orphan_pending,
    Not(reclaimed),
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
