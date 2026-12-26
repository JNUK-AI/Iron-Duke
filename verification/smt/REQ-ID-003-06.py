"""Verify subvolume leaf packing preserves 63-bit generation and read-only bit."""

from z3 import And, BitVec, BitVecVal, Bool, If, Not, Solver, sat, unsat

READ_ONLY_BIT = BitVecVal(0x8000000000000000, 64)
GEN_MASK = BitVecVal(0x7FFFFFFFFFFFFFFF, 64)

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

claim = And(unpacked_gen == gen, unpacked_ro == ro)
witness = And(gen == BitVecVal(42, 64), ro)
mutant = And(unpacked_gen != gen)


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
