"""Verify distinct subvolume device IDs and EXDEV cross-subvolume hard-link guards."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# PortalStatus enum coverage:

PREFIX = 1000000

sub_a = Int("sub_a")
sub_b = Int("sub_b")
dev_a = Int("dev_a")
dev_b = Int("dev_b")
link_allowed = Bool("link_allowed")

PORTAL_OK = 0
PORTAL_INVALID_ARGS = 1
PORTAL_NOT_FOUND = 2
PORTAL_CYCLE = 3
PORTAL_CROSS_DEVICE_LINK = 4
PORTAL_TABLE_FULL = 5
portal_status = Int("portal_status")
domain = And(
    Or(portal_status == 0, portal_status == 1, portal_status == 2, portal_status == 3, portal_status == 4, portal_status == 5),
    sub_a >= 1,
    sub_a <= 999999,
    sub_b >= 1,
    sub_b <= 999999,
    dev_a == PREFIX + sub_a,
    dev_b == PREFIX + sub_b,
    link_allowed == (sub_a == sub_b),
)

mutant_domain = And(
    sub_a >= 1,
    sub_a <= 999999,
    sub_b >= 1,
    sub_b <= 999999,
    dev_a == PREFIX + sub_a,
    dev_b == PREFIX + sub_b,
)

claim = And(
    Implies(sub_a != sub_b, dev_a != dev_b),
    link_allowed == (sub_a == sub_b),
)

witness = And(sub_a == 1, sub_b == 2, dev_a != dev_b, Not(link_allowed))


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
