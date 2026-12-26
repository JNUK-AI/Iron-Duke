"""Verify stream status translation, rollback atomicity, and resource prediction."""

from z3 import And, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat

# AllocStatus encoding: 0=Ok, 1=InvalidArgs, 2=OutOfSpace, 3=TableFull, 4=NotFound, 5=RefOverflow, 6=AlreadyQuarantined.
# StreamStatus encoding: 0=Ok, 1=InvalidArgs, 2=NotRegularFile, 3=OutOfSpace, 4=CorruptExtent.
alloc_st = Int("alloc_st")
existing_ext = Bool("existing_ext")
stream_st = Int("stream_st")
tx_failed = Bool("tx_failed")
state_before = Int("state_before")
state_after = Int("state_after")
free_pool = Int("free_pool")
free_alloc = Int("free_alloc")
entries_used = Int("entries_used")
max_entries = 256
needs_promo = Bool("needs_promo")
tail_cow = Bool("tail_cow")
needed_blocks = Int("needed_blocks")
predict_ok = Bool("predict_ok")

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
    state_before >= 0,
    state_after == If(tx_failed, state_before, state_before + 1),
    free_pool >= 0,
    free_alloc >= 0,
    entries_used >= 0,
    entries_used <= max_entries,
    needed_blocks == If(needs_promo, 1, If(tail_cow, 1, 0)),
    predict_ok == And(free_pool >= needed_blocks, free_alloc >= needed_blocks, entries_used + needed_blocks <= max_entries),
)

mutant_domain = And(
    alloc_st >= 0,
    alloc_st <= 6,
    stream_st == If(alloc_st == 0, 0, If(alloc_st == 2, 3, 4)),
    state_before >= 0,
    state_after == state_before + 1,
    free_pool >= 0,
    free_alloc >= 0,
    entries_used >= 0,
    entries_used <= max_entries,
    needed_blocks == If(needs_promo, 1, If(tail_cow, 1, 0)),
    predict_ok == True,  # noqa: E712
)

claim = And(
    Implies(alloc_st == 3, stream_st == 3),
    Implies(alloc_st == 2, stream_st == 3),
    Implies(alloc_st == 5, stream_st == 3),
    Implies(alloc_st == 6, stream_st == 4),
    Implies(tx_failed, state_after == state_before),
    Implies(predict_ok, And(free_pool >= needed_blocks, free_alloc >= needed_blocks)),
)

witness = And(
    alloc_st == 3,
    existing_ext,
    tx_failed,
    state_before == 42,
    needs_promo,
    Not(tail_cow),
    free_pool == 2,
    free_alloc == 2,
    entries_used == 10,
    predict_ok,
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
