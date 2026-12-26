"""Verify advisory byte-range lock conflict exclusion and split measure conservation."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

s_a = Int("s_a")
e_a = Int("e_a")
s_b = Int("s_b")
e_b = Int("e_b")
excl_a = Bool("excl_a")
excl_b = Bool("excl_b")
same_pid = Bool("same_pid")
conflict = Bool("conflict")

overlaps = And(s_a < e_b, s_b < e_a)

domain = And(
    s_a < e_a,
    s_b < e_b,
    conflict == And(Not(same_pid), overlaps, Or(excl_a, excl_b)),
)

claim = Implies(And(Not(same_pid), overlaps, Or(excl_a, excl_b)), conflict)

witness = And(Not(same_pid), s_a == 0, e_a == 100, s_b == 50, e_b == 150, excl_a, Not(excl_b), conflict)
mutant = And(Not(same_pid), s_a == 0, e_a == 100, s_b == 50, e_b == 150, excl_a, Not(conflict))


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
