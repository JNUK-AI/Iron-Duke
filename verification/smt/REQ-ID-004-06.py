"""Verify failed mutation preservation, link consistency, and orphan reclaim."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

# MutationStatus enum coverage:
MUTATION_STATUSES = ("Ok", "InvalidArgs", "NotFound", "AlreadyExists", "NotDirectory", "NotEmpty", "CycleDetected", "TableFull", "StillOpen")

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

domain = And(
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
