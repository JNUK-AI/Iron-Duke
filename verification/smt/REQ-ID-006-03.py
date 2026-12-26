"""Verify GGUF tensor alignment rounds offsets onto 4096 B boundaries without overflow."""

from z3 import And, BitVec, BitVecVal, Implies, Not, Solver, UGE, ULE, ULT, sat, unsat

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

claim = And(
    UGE(aligned, cursor),
    (aligned & mask) == BitVecVal(0, 64),
    ULT(pad, BitVecVal(4096, 64)),
)

witness = And(cursor == BitVecVal(123, 64), aligned == BitVecVal(4096, 64))
mutant = (aligned & mask) != BitVecVal(0, 64)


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
