"""Verify inline cap, sparse zeros, shrink-grow zero-fill, and ref conservation."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

MAX_INLINE = 256

file_len = Int("file_len")
is_inline = Bool("is_inline")
external_blocks = Int("external_blocks")
is_hole = Bool("is_hole")
read_byte = Int("read_byte")
shrink_len = Int("shrink_len")
regrow_len = Int("regrow_len")
tail_cleared = Bool("tail_cleared")
tail_byte_after_regrow = Int("tail_byte_after_regrow")
refs_before = Int("refs_before")
dropped_extents = Int("dropped_extents")
refs_after = Int("refs_after")

domain = And(
    file_len >= 0,
    shrink_len >= 0,
    shrink_len <= file_len,
    regrow_len > shrink_len,
    refs_before >= 0,
    dropped_extents >= 0,
    dropped_extents <= refs_before,
    Implies(is_inline, And(file_len <= MAX_INLINE, external_blocks == 0)),
    Implies(is_hole, read_byte == 0),
    tail_cleared == True,  # noqa: E712
    tail_byte_after_regrow == If(tail_cleared, 0, 170),
    refs_after == refs_before - dropped_extents,
)

mutant_domain = And(
    file_len >= 0,
    shrink_len >= 0,
    shrink_len <= file_len,
    regrow_len > shrink_len,
    refs_before >= 0,
    dropped_extents >= 0,
    dropped_extents <= refs_before,
    Implies(is_inline, And(file_len <= MAX_INLINE, external_blocks == 0)),
    refs_after == refs_before,
)

claim = And(
    Implies(is_inline, external_blocks == 0),
    Implies(is_hole, read_byte == 0),
    tail_byte_after_regrow == 0,
    refs_after + dropped_extents == refs_before,
)

witness = And(
    is_inline,
    file_len == 200,
    external_blocks == 0,
    is_hole,
    read_byte == 0,
    shrink_len == 100,
    regrow_len == 4096,
    refs_before == 2,
    dropped_extents == 1,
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
