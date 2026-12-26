"""Verify dual-zone superblock ring slots stay disjoint from boot pad blocks 0 to 15."""

from z3 import And, Int, Not, Solver, sat, unsat

BOOT_PAD_BLOCKS = 16
MIN_BLOCKS = 256
MAX_BLOCKS = 68719476736

total_blocks = Int("total_blocks")
slot0 = Int("slot0")
slot1 = Int("slot1")
slot2 = Int("slot2")
slot3 = Int("slot3")

domain = And(
    total_blocks >= MIN_BLOCKS,
    total_blocks <= MAX_BLOCKS,
    slot0 == 16,
    slot1 == 17,
    slot2 == total_blocks - 2,
    slot3 == total_blocks - 1,
)

mutant_domain = And(
    total_blocks >= MIN_BLOCKS,
    total_blocks <= MAX_BLOCKS,
    slot0 >= 0,
    slot1 == 17,
    slot2 == total_blocks - 2,
    slot3 == total_blocks - 1,
)

claim = And(
    slot0 >= BOOT_PAD_BLOCKS,
    slot1 >= BOOT_PAD_BLOCKS,
    slot2 >= BOOT_PAD_BLOCKS,
    slot3 >= BOOT_PAD_BLOCKS,
    slot0 < slot1,
    slot1 < slot2,
    slot2 < slot3,
    slot3 < total_blocks,
)

witness = And(total_blocks == 256)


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
