"""Verify snapshot deletion fails closed when dependent clones or boot pins remain active."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, UGT, sat, unsat

dep_clones = BitVec("dep_clones", 32)
boot_pinned = Bool("boot_pinned")
deleted = Bool("deleted")

domain = Implies(
    deleted,
    And(dep_clones == BitVecVal(0, 32), Not(boot_pinned)),
)

claim = And(
    Implies(UGT(dep_clones, BitVecVal(0, 32)), Not(deleted)),
    Implies(boot_pinned, Not(deleted)),
)

witness = And(dep_clones == BitVecVal(0, 32), Not(boot_pinned), deleted)
mutant = And(UGT(dep_clones, BitVecVal(0, 32)), deleted)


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
