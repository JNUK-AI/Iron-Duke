"""Verify chroot parent clamping keeps depth >= 0 and rejects over 40 symlink hops."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

MAX_HOPS = 40

depth_before = Int("depth_before")
depth_after = Int("depth_after")
hops = Int("hops")
status_eloop = Bool("status_eloop")

domain = And(
    depth_before >= 0,
    depth_after == If(depth_before > 0, depth_before - 1, 0),
    hops >= 0,
    status_eloop == (hops > MAX_HOPS),
)

mutant_domain = And(
    depth_before >= 0,
    depth_after == If(depth_before > 0, depth_before - 1, 0),
    hops >= 0,
    status_eloop == (hops > MAX_HOPS + 10),
)

claim = And(
    depth_after >= 0,
    Implies(hops > MAX_HOPS, status_eloop),
)

witness = And(depth_before == 0, depth_after == 0, hops == 41, status_eloop)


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
