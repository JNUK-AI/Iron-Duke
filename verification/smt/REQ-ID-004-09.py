"""Verify stream transaction error translation, inline promotion, and pool rollback."""

from z3 import And, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat

# StreamStatus encoding:
# 0=Ok, 1=InvalidArgs, 2=NotRegularFile, 3=OutOfSpace, 4=CorruptExtent.
# AllocStatus encoding:
# 0=Ok, 1=InvalidArgs, 2=OutOfSpace, 3=TableFull,
# 4=NotFound, 5=RefOverflow, 6=AlreadyQuarantined.
alloc_st = Int("alloc_st")
existing_ext = Bool("existing_ext")
stream_st = Int("stream_st")
promo_ok = Bool("promo_ok")
pool_before = Int("pool_before")
pool_after = Int("pool_after")

domain = And(
    alloc_st >= 0,
    alloc_st <= 6,
    stream_st == If(
        alloc_st == 0,
        0,
        If(
            Or(alloc_st == 2, alloc_st == 3, alloc_st == 5),
            3,
            If(
                alloc_st == 6,
                4,
                If(alloc_st == 4, If(existing_ext, 4, 1), 1),
            ),
        ),
    ),
    pool_before >= 0,
    pool_before <= 32,
    Implies(Not(promo_ok), pool_after == pool_before),
    Implies(promo_ok, pool_after >= pool_before),
)

mutant_domain = And(
    alloc_st >= 0,
    alloc_st <= 6,
    stream_st == If(alloc_st == 0, 0, If(alloc_st == 2, 3, 4)),
    pool_before >= 0,
    pool_before <= 32,
    pool_after == pool_before + 1,
)

claim = And(
    Implies(alloc_st == 2, stream_st == 3),
    Implies(alloc_st == 3, stream_st == 3),
    Implies(alloc_st == 5, stream_st == 3),
    Implies(alloc_st == 6, stream_st == 4),
    Implies(Not(promo_ok), pool_after == pool_before),
)

witness = And(
    alloc_st == 3,
    existing_ext,
    Not(promo_ok),
    pool_before == 4,
    pool_after == 4,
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
