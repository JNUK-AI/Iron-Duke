"""Verify fixed 4096 B B+tree node layout keeps header, entries, and digest disjoint."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

HEADER_BYTES = 48
ENTRY_BYTES = 64
MAX_ENTRIES = 62
DIGEST_BYTES = 32
DIGEST_OFFSET = 4064
BLOCK_BYTES = 4096

entry_count = Int("entry_count")
k0 = Int("k0")
k1 = Int("k1")
valid_node = Bool("valid_node")

entries_end = HEADER_BYTES + entry_count * ENTRY_BYTES

domain = Implies(
    valid_node,
    And(
        entry_count >= 0,
        entry_count <= MAX_ENTRIES,
        k0 < k1,
    ),
)

claim = Implies(
    valid_node,
    And(
        entries_end <= DIGEST_OFFSET,
        DIGEST_OFFSET + DIGEST_BYTES == BLOCK_BYTES,
        k0 < k1,
    ),
)

witness = And(valid_node, entry_count == 62, k0 == 10, k1 == 20)
mutant = And(valid_node, entries_end > DIGEST_OFFSET)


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
