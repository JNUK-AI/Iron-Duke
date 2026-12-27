"""Verify reflink clones share extents by reference count with zero copied blocks."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

# ReflinkStatus enum coverage:
REFLINK_STATUSES = ("Ok", "InvalidArgs", "NotRegularFile", "ExtentError")

ref_before = Int("ref_before")
ref_after = Int("ref_after")
blocks_copied = Int("blocks_copied")
cloned_ok = Bool("cloned_ok")

domain = And(
    ref_before >= 1,
    Implies(cloned_ok, And(ref_after == ref_before + 1, blocks_copied == 0)),
)

mutant_domain = And(
    ref_before >= 1,
    Implies(cloned_ok, And(ref_after == ref_before + 1, blocks_copied >= 0)),
)

claim = Implies(cloned_ok, And(ref_after > ref_before, blocks_copied == 0))

witness = And(cloned_ok, ref_before == 1, ref_after == 2, blocks_copied == 0)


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
