"""Verify degraded pool quorum gates online I/O and UEFI boot fail-closed."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

members = Int("members")
online = Int("online")
meta_parity = Int("meta_parity")
data_parity = Int("data_parity")
meta_ok = Bool("meta_ok")
data_ok = Bool("data_ok")
serve_io = Bool("serve_io")
boot_uefi = Bool("boot_uefi")

domain = And(
    members >= 4,
    members <= 16,
    online >= 0,
    online <= members,
    meta_parity >= 1,
    meta_parity <= 3,
    data_parity >= 1,
    data_parity <= 3,
    meta_ok == ((members - online) <= meta_parity),
    data_ok == ((members - online) <= data_parity),
    serve_io == And(meta_ok, data_ok),
    boot_uefi == serve_io,
)

claim = And(
    Implies(serve_io, And(meta_ok, data_ok, (members - online) <= meta_parity, (members - online) <= data_parity)),
    Implies(boot_uefi, serve_io),
)
witness = And(members == 10, online == 8, meta_parity == 2, data_parity == 3, serve_io, boot_uefi)
mutant = And(serve_io, Not(meta_ok))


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
