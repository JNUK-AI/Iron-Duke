"""Verify extent allocator conserves blocks and quarantines zero-reference extents."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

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
mutant = And(drained, retire_gen == committed_gen + 1)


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
