"""Verify subvolume leaf packing preserves 63-bit generation and read-only bit."""

from z3 import And, BitVec, BitVecVal, Bool, If, Not, Solver, sat, unsat

READ_ONLY_BIT = BitVecVal(0x8000000000000000, 64)
GEN_MASK = BitVecVal(0x7FFFFFFFFFFFFFFF, 64)
BAD_GEN_MASK = BitVecVal(0x00000000FFFFFFFF, 64)

gen = BitVec("gen", 64)
ro = Bool("ro")
packed = BitVec("packed", 64)
unpacked_gen = BitVec("unpacked_gen", 64)
unpacked_ro = Bool("unpacked_ro")

domain = And(
    gen != BitVecVal(0, 64),
    (gen & READ_ONLY_BIT) == BitVecVal(0, 64),
    packed == If(ro, gen | READ_ONLY_BIT, gen),
    unpacked_gen == (packed & GEN_MASK),
    unpacked_ro == ((packed & READ_ONLY_BIT) != BitVecVal(0, 64)),
)

mutant_domain = And(
    gen != BitVecVal(0, 64),
    (gen & READ_ONLY_BIT) == BitVecVal(0, 64),
    packed == If(ro, gen | READ_ONLY_BIT, gen),
    unpacked_gen == (packed & BAD_GEN_MASK),
    unpacked_ro == ((packed & READ_ONLY_BIT) != BitVecVal(0, 64)),
)

claim = And(unpacked_gen == gen, unpacked_ro == ro)
witness = And(gen == BitVecVal(42, 64), ro)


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
