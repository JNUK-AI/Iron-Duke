"""Verify guaranteed block reservations shield subvolumes from encroaching peer writes."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

pool_total = Int("pool_total")
used_sub1 = Int("used_sub1")
used_sub2 = Int("used_sub2")
guar_sub1 = Int("guar_sub1")
req_sub2 = Int("req_sub2")
allowed = Bool("allowed")

free_pool = pool_total - used_sub1 - used_sub2
unmet_sub1 = If(guar_sub1 > used_sub1, guar_sub1 - used_sub1, 0)
unreserved = free_pool - unmet_sub1

domain = And(
    pool_total >= 1,
    used_sub1 >= 0,
    used_sub2 >= 0,
    guar_sub1 >= 0,
    req_sub2 >= 1,
    free_pool >= unmet_sub1,
    allowed == (req_sub2 <= unreserved),
)

claim = Implies(allowed, (free_pool - req_sub2) >= unmet_sub1)

witness = And(pool_total == 10, used_sub1 == 1, used_sub2 == 4, guar_sub1 == 4, req_sub2 == 2, allowed)
mutant = And(pool_total == 10, used_sub1 == 1, used_sub2 == 4, guar_sub1 == 4, req_sub2 == 3, allowed)


def main() -> None:
    """Execute soundness, witness, and mutant checks under Z3."""
    for name, expr, expected in (
        ("counterexample", Not(claim), unsat),
        ("witness", And(claim, witness), sat),
        ("mutant", And(claim, Not(mutant)), sat),
    ):
        solver = Solver()
        solver.add(domain, expr)
        actual = solver.check()
        if actual != expected:
            raise RuntimeError(f"{name}: expected {expected}, got {actual}")


if __name__ == "__main__":
    main()
