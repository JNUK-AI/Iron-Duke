"""Verify monotonic lock rank ordering prevents inversion across 4 SMP workers."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

held_rank = Int("held_rank")
req_rank = Int("req_rank")
active_readers = Int("active_readers")
commit_held = Bool("commit_held")
acquired = Bool("acquired")

domain = And(
    held_rank >= 0,
    held_rank <= 3,
    req_rank >= 1,
    req_rank <= 3,
    active_readers >= 0,
    active_readers <= 4,
    acquired == And(req_rank > held_rank, Implies(req_rank == 1, Not(commit_held)), Implies(req_rank == 2, And(Not(commit_held), active_readers == 0))),
)

mutant_domain = And(
    held_rank >= 0,
    held_rank <= 3,
    req_rank >= 1,
    req_rank <= 3,
    active_readers >= 0,
    active_readers <= 4,
    acquired == (req_rank >= held_rank),
)

claim = And(
    Implies(acquired, req_rank > held_rank),
    Implies(And(acquired, req_rank == 2), active_readers == 0),
    Implies(And(acquired, req_rank == 1), Not(commit_held)),
)

witness = And(held_rank == 0, req_rank == 1, active_readers == 2, Not(commit_held), acquired)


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
