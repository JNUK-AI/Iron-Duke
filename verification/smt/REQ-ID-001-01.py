"""Verify 4096 B block index bounds stay within 1 MB to 256 TB volumes."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MIN_BLOCKS = 256
MAX_BLOCKS = 68719476736
BLOCK_BYTES = 4096

total_blocks = Int("total_blocks")
block_index = Int("block_index")
accepted = Bool("accepted")

domain = And(
    total_blocks >= 0,
    block_index >= 0,
    Implies(
        accepted,
        And(
            total_blocks >= MIN_BLOCKS,
            total_blocks <= MAX_BLOCKS,
            block_index >= 0,
            block_index < total_blocks,
        ),
    ),
)

mutant_domain = And(
    total_blocks >= 0,
    block_index >= 0,
    Implies(
        accepted,
        And(
            total_blocks >= MIN_BLOCKS,
            total_blocks <= MAX_BLOCKS,
            block_index >= 0,
        ),
    ),
)

claim = Implies(
    accepted,
    And(
        total_blocks * BLOCK_BYTES >= 1048576,
        total_blocks * BLOCK_BYTES <= 281474976710656,
        block_index < total_blocks,
    ),
)

witness = And(accepted, total_blocks == 1024, block_index == 17)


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
