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
        ULT(target_gen, BitVecVal(0xFFFFFFFFFFFFFFFF, 64)),
        restored_gen == target_gen + BitVecVal(1, 64),
        target_root == snap_root,
    ),
)

mutant_domain = Implies(
    rolled_back,
    And(
        ULT(target_gen, BitVecVal(0xFFFFFFFFFFFFFFFF, 64)),
        restored_gen == snap_gen,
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
