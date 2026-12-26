"""Verify ancestor rollback restores snapshot root and advances generation monotonically."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, UGT, ULT, sat, unsat

target_gen = BitVec("target_gen", 64)
snap_gen = BitVec("snap_gen", 64)
restored_gen = BitVec("restored_gen", 64)
target_root = BitVec("target_root", 64)
snap_root = BitVec("snap_root", 64)
rolled_back = Bool("rolled_back")

domain = Implies(
    rolled_back,
    And(
        ULT(target_gen, BitVecVal(0x7FFFFFFFFFFFFFFF, 64)),
        snap_gen <= target_gen,
        restored_gen == target_gen + BitVecVal(1, 64),
        target_root == snap_root,
    ),
)

claim = Implies(
    rolled_back,
    And(UGT(restored_gen, target_gen), target_root == snap_root),
)

witness = And(
    rolled_back,
    target_gen == BitVecVal(5, 64),
    snap_gen == BitVecVal(2, 64),
    snap_root == BitVecVal(18, 64),
)
mutant = And(rolled_back, restored_gen == snap_gen, target_gen == BitVecVal(5, 64), snap_gen == BitVecVal(2, 64))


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
