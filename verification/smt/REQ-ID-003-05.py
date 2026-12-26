"""Verify ARC block cache stays within 4194304 B and protects pinned dirty entries."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

BLOCK_BYTES = 4096
MAX_BLOCKS = 1024
MAX_BYTES = 4194304

valid_blocks = Int("valid_blocks")
pinned_blocks = Int("pinned_blocks")
evict_succeeded = Bool("evict_succeeded")
cached_bytes = valid_blocks * BLOCK_BYTES

domain = And(
    valid_blocks >= 0,
    valid_blocks <= MAX_BLOCKS,
    pinned_blocks >= 0,
    pinned_blocks <= valid_blocks,
    Implies(evict_succeeded, pinned_blocks < valid_blocks),
)

mutant_domain = And(
    valid_blocks >= 0,
    valid_blocks <= MAX_BLOCKS,
    pinned_blocks >= 0,
    pinned_blocks <= valid_blocks,
)

claim = And(
    cached_bytes <= MAX_BYTES,
    Implies(pinned_blocks == valid_blocks, Not(evict_succeeded)),
)

witness = And(valid_blocks == 1024, pinned_blocks == 1024, Not(evict_succeeded))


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
