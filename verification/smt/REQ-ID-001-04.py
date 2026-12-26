"""Verify superblock wire layout size, non-zero generation, and root pointer bounds."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

HEADER_BYTES = 64
RESERVED_BYTES = 4000
DIGEST_BYTES = 32
BLOCK_BYTES = 4096
MIN_BLOCKS = 256
MAX_BLOCKS = 68719476736

format_version = Int("format_version")
generation = Int("generation")
total_blocks = Int("total_blocks")
subvol_root = Int("subvol_root")
extent_root = Int("extent_root")
cas_root = Int("cas_root")
valid = Bool("valid")

domain = And(
    format_version >= 0,
    generation >= 0,
    total_blocks >= 0,
    subvol_root >= 0,
    extent_root >= 0,
    cas_root >= 0,
    Implies(
        valid,
        And(
            format_version == 1,
            generation >= 1,
            total_blocks >= MIN_BLOCKS,
            total_blocks <= MAX_BLOCKS,
            Or(subvol_root == 0, subvol_root < total_blocks),
            Or(extent_root == 0, extent_root < total_blocks),
            Or(cas_root == 0, cas_root < total_blocks),
        ),
    ),
)

mutant_domain = And(
    format_version >= 0,
    generation >= 0,
    total_blocks >= 0,
    subvol_root >= 0,
    extent_root >= 0,
    cas_root >= 0,
    Implies(
        valid,
        And(
            format_version == 1,
            total_blocks >= MIN_BLOCKS,
            total_blocks <= MAX_BLOCKS,
            Or(subvol_root == 0, subvol_root < total_blocks),
            Or(extent_root == 0, extent_root < total_blocks),
            Or(cas_root == 0, cas_root < total_blocks),
        ),
    ),
)

claim = And(
    HEADER_BYTES + RESERVED_BYTES + DIGEST_BYTES == BLOCK_BYTES,
    Implies(
        valid,
        And(
            format_version == 1,
            generation >= 1,
            subvol_root < total_blocks,
            extent_root < total_blocks,
            cas_root < total_blocks,
        ),
    ),
)

witness = And(
    valid,
    format_version == 1,
    generation == 1,
    total_blocks == 512,
    subvol_root == 20,
    extent_root == 21,
    cas_root == 0,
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
