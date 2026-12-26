"""Verify security attributes deny unprivileged writers without root and admin."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

is_security_ns = Bool("is_security_ns")
is_root = Bool("is_root")
has_admin_right = Bool("has_admin_right")
has_write_right = Bool("has_write_right")
allowed = Bool("allowed")

domain = And(
    allowed == Implies(is_security_ns, And(is_root, has_admin_right)),
    Implies(Not(is_security_ns), allowed == has_write_right),
)

mutant_domain = And(
    Implies(Not(is_security_ns), allowed == has_write_right),
)

claim = Implies(And(is_security_ns, Not(And(is_root, has_admin_right))), Not(allowed))

witness = And(is_security_ns, Not(is_root), has_write_right, Not(has_admin_right), Not(allowed))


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
