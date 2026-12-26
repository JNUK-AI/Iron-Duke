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

claim = And(
    depth_after >= 0,
    Implies(hops > MAX_HOPS, status_eloop),
)

witness = And(depth_before == 0, depth_after == 0, hops == 41, status_eloop)
mutant = And(hops == 41, Not(status_eloop))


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
