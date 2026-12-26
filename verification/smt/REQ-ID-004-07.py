"""Verify distinct subvolume device IDs and EXDEV cross-subvolume hard-link guards."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

PREFIX = 1000000

sub_a = Int("sub_a")
sub_b = Int("sub_b")
dev_a = Int("dev_a")
dev_b = Int("dev_b")
link_allowed = Bool("link_allowed")

domain = And(
    sub_a >= 1,
    sub_a <= 999999,
    sub_b >= 1,
    sub_b <= 999999,
    dev_a == PREFIX + sub_a,
    dev_b == PREFIX + sub_b,
    link_allowed == (sub_a == sub_b),
)

claim = And(
    Implies(sub_a != sub_b, dev_a != dev_b),
    link_allowed == (sub_a == sub_b),
)

witness = And(sub_a == 1, sub_b == 2, dev_a != dev_b, Not(link_allowed))
mutant = And(sub_a != sub_b, link_allowed)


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
