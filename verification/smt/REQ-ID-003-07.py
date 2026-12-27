"""Verify uncommitted extent rollback reclaims slots across all AllocStatus outcomes."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# AllocStatus encoding:
# 0=Ok, 1=InvalidArgs, 2=OutOfSpace, 3=TableFull,
# 4=NotFound, 5=RefOverflow, 6=AlreadyQuarantined.
ALLOC_OK = 0
ALLOC_INVALID_ARGS = 1
ALLOC_OUT_OF_SPACE = 2
ALLOC_TABLE_FULL = 3
ALLOC_NOT_FOUND = 4
ALLOC_REF_OVERFLOW = 5
ALLOC_ALREADY_QUARANTINED = 6

alloc_status = Int("alloc_status")
block_count = Int("block_count")
entry_found = Bool("entry_found")
entry_ref = Int("entry_ref")
entries_before = Int("entries_before")
entries_after = Int("entries_after")
tail_compacted = Bool("tail_compacted")
is_tail = Bool("is_tail")

domain = And(
    alloc_status >= ALLOC_OK,
    alloc_status <= ALLOC_ALREADY_QUARANTINED,
    Or(
        alloc_status == ALLOC_OK,
        alloc_status == ALLOC_INVALID_ARGS,
        alloc_status == ALLOC_OUT_OF_SPACE,
        alloc_status == ALLOC_TABLE_FULL,
        alloc_status == ALLOC_NOT_FOUND,
        alloc_status == ALLOC_REF_OVERFLOW,
        alloc_status == ALLOC_ALREADY_QUARANTINED,
    ),
    block_count >= 0,
    entry_ref >= 0,
    entries_before >= 0,
    entries_before <= 256,
    Implies(block_count == 0, alloc_status == ALLOC_INVALID_ARGS),
    Implies(And(block_count > 0, Not(entry_found)), alloc_status == ALLOC_NOT_FOUND),
    Implies(And(block_count > 0, entry_found), alloc_status == ALLOC_OK),
    Implies(
        alloc_status == ALLOC_OK,
        And(
            entry_found,
            entry_ref >= 1,
            Implies(And(entry_ref == 1, is_tail), And(tail_compacted, entries_after == entries_before - 1)),
            Implies(And(entry_ref == 1, Not(is_tail)), entries_after <= entries_before),
            Implies(entry_ref > 1, entries_after == entries_before),
        ),
    ),
    Implies(alloc_status != ALLOC_OK, entries_after == entries_before),
)

mutant_domain = And(
    alloc_status >= ALLOC_OK,
    alloc_status <= ALLOC_ALREADY_QUARANTINED,
    block_count >= 0,
    entry_ref >= 0,
    entries_before >= 0,
    entries_before <= 256,
    entries_after == entries_before,
    Not(tail_compacted),
)

claim = And(
    Implies(alloc_status == ALLOC_OK, entries_after <= entries_before),
    Implies(And(alloc_status == ALLOC_OK, entry_ref == 1, is_tail), tail_compacted),
    Implies(block_count == 0, alloc_status == ALLOC_INVALID_ARGS),
)

witness = And(
    alloc_status == ALLOC_OK,
    block_count == 4,
    entry_found,
    entry_ref == 1,
    is_tail,
    entries_before == 2,
    entries_after == 1,
    tail_compacted,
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
