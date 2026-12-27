"""Verify guaranteed block reservations shield subvolumes from encroaching peer writes."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

# ReservationStatus enum coverage:
RESERVATION_STATUSES = ("Ok", "InvalidArgs", "NotFound", "InsufficientPoolSpace", "EncroachesReservation", "TableFull", "Underflow")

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

mutant_domain = And(
    pool_total >= 1,
    used_sub1 >= 0,
    used_sub2 >= 0,
    guar_sub1 >= 0,
    req_sub2 >= 1,
    free_pool >= unmet_sub1,
    allowed == (req_sub2 <= free_pool),
)

claim = Implies(allowed, (free_pool - req_sub2) >= unmet_sub1)

witness = And(pool_total == 10, used_sub1 == 1, used_sub2 == 4, guar_sub1 == 4, req_sub2 == 2, allowed)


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
