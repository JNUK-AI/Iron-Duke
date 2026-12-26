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
        Implies(entry_count >= 2, k0 < k1),
    ),
)

mutant_domain = Implies(
    valid_node,
    And(
        entry_count >= 0,
        entry_count <= MAX_ENTRIES + 4,
        Implies(entry_count >= 2, k0 < k1),
    ),
)

claim = Implies(
    valid_node,
    And(
        HEADER_BYTES + MAX_ENTRIES * ENTRY_BYTES + 48 + DIGEST_BYTES == BLOCK_BYTES,
        entries_end <= DIGEST_OFFSET,
        Implies(entry_count >= 2, k0 < k1),
    ),
)

witness = And(valid_node, entry_count == 62, k0 == 10, k1 == 20)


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
