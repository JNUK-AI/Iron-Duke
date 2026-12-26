"""Verify concurrent writes against pinned extents redirect to disjoint shadow blocks."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Or, Solver, UGT, ULE, ULT, sat, unsat

pin_start = BitVec("pin_start", 64)
pin_len = BitVec("pin_len", 64)
shadow_start = BitVec("shadow_start", 64)
shadow_len = BitVec("shadow_len", 64)
pinned = Bool("pinned")
redirected = Bool("redirected")

pin_end = pin_start + pin_len
shadow_end = shadow_start + shadow_len

domain = And(
    UGT(pin_len, BitVecVal(0, 64)),
    UGT(shadow_len, BitVecVal(0, 64)),
    ULE(pin_start, BitVecVal(0xFFFFFFFFFFFFFFFF, 64) - pin_len),
    ULE(shadow_start, BitVecVal(0xFFFFFFFFFFFFFFFF, 64) - shadow_len),
    Implies(
        pinned,
        And(
            redirected,
            Or(ULE(shadow_end, pin_start), ULE(pin_end, shadow_start)),
        ),
    ),
)

claim = Implies(
    pinned,
    And(
        redirected,
        Not(And(ULT(pin_start, shadow_end), ULT(shadow_start, pin_end))),
    ),
)

witness = And(
    pinned,
    pin_start == BitVecVal(18, 64),
    pin_len == BitVecVal(4, 64),
    shadow_start == BitVecVal(22, 64),
    shadow_len == BitVecVal(4, 64),
)
mutant = And(pinned, ULT(pin_start, shadow_end), ULT(shadow_start, pin_end))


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
