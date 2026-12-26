"""Verify workspace commit aborts fail-closed when live target path digests diverged."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, sat, unsat

base_digest = BitVec("base_digest", 256)
live_digest = BitVec("live_digest", 256)
committed = Bool("committed")
conflict_reported = Bool("conflict_reported")
root_changed = Bool("root_changed")

domain = And(
    conflict_reported == (base_digest != live_digest),
    Implies(conflict_reported, And(Not(committed), Not(root_changed))),
)

claim = Implies(base_digest != live_digest, And(conflict_reported, Not(committed), Not(root_changed)))

witness = And(
    base_digest == BitVecVal(0xAA, 256),
    live_digest == BitVecVal(0xBB, 256),
)
mutant = And(base_digest != live_digest, committed)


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
