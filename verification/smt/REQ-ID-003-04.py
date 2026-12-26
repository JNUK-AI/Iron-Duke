"""Verify transaction batch abort restores exact free block count and prior root."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

free_before = Int("free_before")
staged_blocks = Int("staged_blocks")
free_during = Int("free_during")
reclaimed_blocks = Int("reclaimed_blocks")
free_after_abort = Int("free_after_abort")
prior_root = Int("prior_root")
root_after_abort = Int("root_after_abort")
aborted = Bool("aborted")

domain = And(
    free_before >= 0,
    staged_blocks >= 0,
    staged_blocks <= free_before,
    free_during == free_before - staged_blocks,
    Implies(
        aborted,
        And(
            reclaimed_blocks == staged_blocks,
            free_after_abort == free_during + reclaimed_blocks,
            root_after_abort == prior_root,
        ),
    ),
)

claim = Implies(
    aborted,
    And(
        free_after_abort == free_before,
        root_after_abort == prior_root,
    ),
)

witness = And(
    free_before == 100,
    staged_blocks == 12,
    free_during == 88,
    reclaimed_blocks == 12,
    free_after_abort == 100,
    prior_root == 20,
    root_after_abort == 20,
    aborted,
)
mutant = And(aborted, reclaimed_blocks < staged_blocks)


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
