"""Verify GGUF tensor alignment rounds offsets onto 4096 B boundaries without overflow."""

from z3 import And, BitVec, BitVecVal, Not, Solver, UGE, ULE, ULT, sat, unsat

cursor = BitVec("cursor", 64)
aligned = BitVec("aligned", 64)
pad = BitVec("pad", 64)

mask = BitVecVal(4095, 64)
limit = BitVecVal(0xFFFFFFFFFFFFFFFF - 4095, 64)

domain = And(
    ULE(cursor, limit),
    aligned == ((cursor + mask) & (~mask)),
    pad == (aligned - cursor),
)

mutant_domain = And(
    ULE(cursor, limit),
    aligned == (cursor + mask),
    pad == (aligned - cursor),
)

claim = And(
    UGE(aligned, cursor),
    (aligned & mask) == BitVecVal(0, 64),
    ULT(pad, BitVecVal(4096, 64)),
)

witness = And(cursor == BitVecVal(123, 64), aligned == BitVecVal(4096, 64))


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
