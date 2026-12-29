"""Verify the online scrubber rejects protected boot pad and superblock ring block indices."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

CLEAN = 0
HEALED = 1
ISOLATED_FAILURE = 2
INVALID_BATCH = 3

outcome = Int("outcome")
block_idx = Int("block_idx")
total_blocks = Int("total_blocks")
is_protected = Bool("is_protected")
wrote_device = Bool("wrote_device")

domain = And(
    Or(
        outcome == CLEAN,
        outcome == HEALED,
        outcome == ISOLATED_FAILURE,
        outcome == INVALID_BATCH,
    ),
    total_blocks >= 256,
    block_idx >= 0,
    is_protected == Or(block_idx < 18, block_idx >= total_blocks - 2),
    Implies(Or(block_idx >= total_blocks, is_protected), And(outcome == INVALID_BATCH, Not(wrote_device))),
    Implies(And(block_idx >= 18, block_idx < total_blocks - 2), outcome != INVALID_BATCH),
    Implies(outcome == CLEAN, Not(wrote_device)),
)

mutant_domain = And(
    Or(
        outcome == CLEAN,
        outcome == HEALED,
        outcome == ISOLATED_FAILURE,
        outcome == INVALID_BATCH,
    ),
    total_blocks >= 256,
    block_idx >= 0,
    is_protected == Or(block_idx < 18, block_idx >= total_blocks - 2),
    Implies(block_idx >= total_blocks, outcome == INVALID_BATCH),
)

claim = Implies(is_protected, And(outcome == INVALID_BATCH, Not(wrote_device)))
witness = And(total_blocks == 256, block_idx == 17, is_protected, outcome == INVALID_BATCH, Not(wrote_device))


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
