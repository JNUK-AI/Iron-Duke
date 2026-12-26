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

mutant_domain = And(
    Implies(
        promoted,
        And(
            is_clone,
            UGT(origin_deps_before, BitVecVal(0, 32)),
            origin_deps_after == origin_deps_before - BitVecVal(1, 32),
        ),
    ),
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
