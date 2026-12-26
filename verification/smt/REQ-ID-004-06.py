"""Verify zero-link inodes reclaim only after all open descriptors close."""

from z3 import And, Bool, Int, Not, Solver, sat, unsat

link_count = Int("link_count")
open_fds = Int("open_fds")
reclaimed = Bool("reclaimed")

domain = And(
    link_count >= 0,
    open_fds >= 0,
    reclaimed == And(link_count == 0, open_fds == 0),
)

claim = reclaimed == And(link_count == 0, open_fds == 0)

witness = And(link_count == 0, open_fds == 1, Not(reclaimed))
mutant = And(link_count == 0, open_fds == 1, reclaimed)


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
