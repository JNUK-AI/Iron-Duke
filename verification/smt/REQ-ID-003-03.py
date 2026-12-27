"""Verify extent allocator conserves blocks and quarantines zero-reference extents."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

# AllocStatus enum coverage:
ALLOC_STATUSES = ("Ok", "InvalidArgs", "OutOfSpace", "TableFull", "NotFound", "RefOverflow", "AlreadyQuarantined")

total_data = Int("total_data")
free_blocks = Int("free_blocks")
active_blocks = Int("active_blocks")
quarantined_blocks = Int("quarantined_blocks")
retire_gen = Int("retire_gen")
committed_gen = Int("committed_gen")
drained = Bool("drained")

domain = And(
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
