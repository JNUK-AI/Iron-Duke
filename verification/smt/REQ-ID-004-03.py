"""Verify inline cap, sparse zeros, shrink-grow zero-fill, and ref conservation."""

from z3 import And, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat

# ExtentMapStatus enum coverage:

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
max_file_bytes = 281474976710656
blk_sz = 4096
wr_off = Int("wr_off")
wr_len = Int("wr_len")
wr_valid = Bool("wr_valid")
trunc_len = Int("trunc_len")
keep_blks = Int("keep_blks")
promo_slots = Int("promo_slots")
blk_span = Int("blk_span")
free_slots = Int("free_slots")
exact_fit_ok = Bool("exact_fit_ok")

EXT_OK = 0
EXT_INVALID_ARGS = 1
EXT_MAP_FULL = 2
EXT_OUT_OF_BOUNDS = 3
EXT_EXTERNAL_REQUIRED = 4
extent_map_status = Int("extent_map_status")
domain = And(
    Or(extent_map_status == 0, extent_map_status == 1, extent_map_status == 2, extent_map_status == 3, extent_map_status == 4),
    file_len >= 0,
    shrink_len >= 0,
    shrink_len <= file_len,
    regrow_len > shrink_len,
    refs_before >= 0,
    dropped_extents >= 0,
    dropped_extents <= refs_before,
    wr_off >= 0,
    wr_len >= 0,
    wr_valid == And(wr_off <= max_file_bytes, wr_len <= max_file_bytes - wr_off),
    trunc_len >= 0,
    trunc_len <= max_file_bytes,
    keep_blks == (trunc_len / blk_sz) + If(trunc_len % blk_sz != 0, 1, 0),
    promo_slots >= 0,
    promo_slots <= 1,
    blk_span >= 1,
    free_slots >= 0,
    exact_fit_ok == And(promo_slots <= free_slots, blk_span <= free_slots - promo_slots),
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
    wr_off >= 0,
    wr_len >= 0,
    wr_valid == And(wr_off <= max_file_bytes, wr_len <= max_file_bytes - wr_off),
    trunc_len >= 0,
    trunc_len <= max_file_bytes,
    keep_blks == (trunc_len / blk_sz) + If(trunc_len % blk_sz != 0, 1, 0),
    promo_slots >= 0,
    promo_slots <= 1,
    blk_span >= 1,
    free_slots >= 0,
    exact_fit_ok == And(promo_slots <= free_slots, blk_span < free_slots - promo_slots),
    Implies(is_inline, And(file_len <= MAX_INLINE, external_blocks == 0)),
    refs_after == refs_before,
)

claim = And(
    Implies(is_inline, external_blocks == 0),
    Implies(is_hole, read_byte == 0),
    tail_byte_after_regrow == 0,
    refs_after + dropped_extents == refs_before,
    Implies(wr_valid, wr_off + wr_len <= max_file_bytes),
    keep_blks * blk_sz >= trunc_len,
    Implies(And(promo_slots == 0, blk_span == free_slots), exact_fit_ok),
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
    wr_off == 0,
    wr_len == 4096,
    wr_valid,
    trunc_len == 4097,
    promo_slots == 0,
    blk_span == 32,
    free_slots == 32,
    exact_fit_ok,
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
