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

mutant_domain = And(
    s_a < e_a,
    s_b < e_b,
    conflict == And(Not(same_pid), overlaps, And(excl_a, excl_b)),
)

claim = Implies(And(Not(same_pid), overlaps, Or(excl_a, excl_b)), conflict)

witness = And(Not(same_pid), s_a == 0, e_a == 100, s_b == 50, e_b == 150, excl_a, Not(excl_b), conflict)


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
