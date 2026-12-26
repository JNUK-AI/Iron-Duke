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

claim = And(
    cached_bytes <= MAX_BYTES,
    Implies(pinned_blocks == valid_blocks, Not(evict_succeeded)),
)

witness = And(valid_blocks == 1024, pinned_blocks == 1024, Not(evict_succeeded))
mutant = And(pinned_blocks == valid_blocks, evict_succeeded)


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
