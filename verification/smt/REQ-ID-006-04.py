"""Verify concurrent writes against pinned extents redirect to disjoint shadow blocks."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Int, Not, Or, Solver, UGT, ULE, ULT, sat, unsat

# PinStatus enum coverage:

pin_start = BitVec("pin_start", 64)
pin_len = BitVec("pin_len", 64)
shadow_start = BitVec("shadow_start", 64)
shadow_len = BitVec("shadow_len", 64)
pinned = Bool("pinned")
redirected = Bool("redirected")

pin_end = pin_start + pin_len
shadow_end = shadow_start + shadow_len
overlaps = And(ULT(pin_start, shadow_end), ULT(shadow_start, pin_end))

PIN_OK = 0
PIN_INVALID_EXTENT = 1
PIN_TABLE_FULL = 2
PIN_OVERFLOW = 3
PIN_NOT_PINNED = 4
PIN_IN_PLACE_DENIED = 5
PIN_OUT_OF_SPACE = 6
pin_status = Int("pin_status")
domain = And(
    Or(pin_status == 0, pin_status == 1, pin_status == 2, pin_status == 3, pin_status == 4, pin_status == 5, pin_status == 6),
    UGT(pin_len, BitVecVal(0, 64)),
    UGT(shadow_len, BitVecVal(0, 64)),
    ULE(pin_start, BitVecVal(0xFFFFFFFFFFFFFFFF, 64) - pin_len),
    ULE(shadow_start, BitVecVal(0xFFFFFFFFFFFFFFFF, 64) - shadow_len),
    Implies(pinned, And(redirected, Not(overlaps))),
)

mutant_domain = And(
    UGT(pin_len, BitVecVal(0, 64)),
    UGT(shadow_len, BitVecVal(0, 64)),
    ULE(pin_start, BitVecVal(0xFFFFFFFFFFFFFFFF, 64) - pin_len),
    ULE(shadow_start, BitVecVal(0xFFFFFFFFFFFFFFFF, 64) - shadow_len),
    Implies(pinned, redirected),
)

claim = Implies(
    pinned,
    And(redirected, Or(ULE(pin_end, shadow_start), ULE(shadow_end, pin_start))),
)

witness = And(
    pinned,
    pin_start == BitVecVal(18, 64),
    pin_len == BitVecVal(4, 64),
    shadow_start == BitVecVal(22, 64),
    shadow_len == BitVecVal(4, 64),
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
