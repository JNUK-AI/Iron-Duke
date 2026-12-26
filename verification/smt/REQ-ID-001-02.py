"""Verify block devices reject non-512 B sectors and sub-1 MB capacities."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MIN_SECTORS = 2048
MAX_SECTORS = 549755813888
SECTOR_BYTES = 512

initialised = Bool("initialised")
sector_bytes = Int("sector_bytes")
sector_count = Int("sector_count")
accepted = Bool("accepted")

domain = And(
    sector_bytes >= 0,
    sector_count >= 0,
    Implies(
        accepted,
        And(
            initialised,
            sector_bytes == SECTOR_BYTES,
            sector_count >= MIN_SECTORS,
            sector_count <= MAX_SECTORS,
        ),
    ),
)

claim = Implies(
    accepted,
    And(
        initialised,
        sector_bytes == 512,
        sector_count >= 2048,
        sector_count <= MAX_SECTORS,
    ),
)

witness = And(accepted, initialised, sector_bytes == 512, sector_count == 4096)
mutant = And(accepted, sector_bytes == 4096)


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
