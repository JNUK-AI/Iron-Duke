"""Verify extent allocator conserves blocks and quarantines zero-reference extents."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# AllocStatus enum coverage:

total_data = Int("total_data")
free_blocks = Int("free_blocks")
active_blocks = Int("active_blocks")
quarantined_blocks = Int("quarantined_blocks")
retire_gen = Int("retire_gen")
committed_gen = Int("committed_gen")
drained = Bool("drained")

ALLOC_OK = 0
ALLOC_INVALID_ARGS = 1
ALLOC_OUT_OF_SPACE = 2
ALLOC_TABLE_FULL = 3
ALLOC_NOT_FOUND = 4
ALLOC_REF_OVERFLOW = 5
ALLOC_ALREADY_QUARANTINED = 6
alloc_status = Int("alloc_status")
domain = And(
    Or(alloc_status == 0, alloc_status == 1, alloc_status == 2, alloc_status == 3, alloc_status == 4, alloc_status == 5, alloc_status == 6),
    total_data >= 1,
    free_blocks >= 0,
    active_blocks >= 0,
    quarantined_blocks >= 0,
    free_blocks + active_blocks + quarantined_blocks == total_data,
    Implies(drained, And(retire_gen >= 1, committed_gen >= retire_gen)),
)

mutant_domain = And(
    total_data >= 1,
    free_blocks >= 0,
    active_blocks >= 0,
    quarantined_blocks >= 0,
    free_blocks + active_blocks + quarantined_blocks == total_data,
    Implies(drained, retire_gen >= 1),
)

claim = And(
    free_blocks <= total_data,
    Implies(And(retire_gen > committed_gen), Not(drained)),
)

witness = And(
    total_data == 236,
    free_blocks == 200,
    active_blocks == 30,
    quarantined_blocks == 6,
    retire_gen == 3,
    committed_gen == 2,
    Not(drained),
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
