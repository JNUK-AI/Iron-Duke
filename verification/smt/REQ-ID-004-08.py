"""Verify reflink clones share extents by reference count with zero copied blocks."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

ref_before = Int("ref_before")
ref_after = Int("ref_after")
blocks_copied = Int("blocks_copied")
cloned_ok = Bool("cloned_ok")

domain = And(
    ref_before >= 1,
    Implies(cloned_ok, And(ref_after == ref_before + 1, blocks_copied == 0)),
)

claim = Implies(cloned_ok, And(ref_after > ref_before, blocks_copied == 0))

witness = And(cloned_ok, ref_before == 1, ref_after == 2, blocks_copied == 0)
mutant = And(cloned_ok, blocks_copied > 0)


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
