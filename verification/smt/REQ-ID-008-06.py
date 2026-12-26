"""Verify deterministic top-K ranking orders by score desc then inode asc."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

score_a = Int("score_a")
inode_a = Int("inode_a")
score_b = Int("score_b")
inode_b = Int("inode_b")
a_before_b = Bool("a_before_b")

domain = And(
    inode_a > 0,
    inode_b > 0,
    inode_a != inode_b,
    a_before_b == Or(score_a > score_b, And(score_a == score_b, inode_a < inode_b)),
)

mutant_domain = And(
    inode_a > 0,
    inode_b > 0,
    inode_a != inode_b,
    a_before_b == (score_a >= score_b),
)

claim = Implies(a_before_b, Or(score_a > score_b, And(score_a == score_b, inode_a < inode_b)))

witness = And(score_a == 100, score_b == 100, inode_a == 5, inode_b == 9, a_before_b)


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
