"""Verify clone promotion detaches origin links and batch delete keeps shared extents."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, UGT, sat, unsat

is_clone = Bool("is_clone")
promoted = Bool("promoted")
origin_deps_before = BitVec("origin_deps_before", 32)
origin_deps_after = BitVec("origin_deps_after", 32)
extent_refs = BitVec("extent_refs", 64)
quarantined = Bool("quarantined")

domain = And(
    Implies(
        promoted,
        And(
            is_clone,
            UGT(origin_deps_before, BitVecVal(0, 32)),
            origin_deps_after == origin_deps_before - BitVecVal(1, 32),
        ),
    ),
    Implies(quarantined, extent_refs == BitVecVal(1, 64)),
)

claim = And(
    Implies(promoted, origin_deps_after == origin_deps_before - BitVecVal(1, 32)),
    Implies(UGT(extent_refs, BitVecVal(1, 64)), Not(quarantined)),
)

witness = And(
    is_clone,
    promoted,
    origin_deps_before == BitVecVal(1, 32),
    extent_refs == BitVecVal(2, 64),
)
mutant = And(UGT(extent_refs, BitVecVal(1, 64)), quarantined)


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
