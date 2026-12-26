"""Verify POSIX DAC sticky-bit guard and unprivileged special-bit clearing on writes."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

euid = Int("euid")
dir_owner = Int("dir_owner")
file_owner = Int("file_owner")
sticky_set = Bool("sticky_set")
is_delete = Bool("is_delete")
allowed = Bool("allowed")
setuid_before = Bool("setuid_before")
setuid_after = Bool("setuid_after")

domain = And(
    euid >= 0,
    dir_owner >= 0,
    file_owner >= 0,
    Implies(
        And(allowed, is_delete, sticky_set),
        Or(euid == 0, euid == dir_owner, euid == file_owner),
    ),
    Implies(euid != 0, Not(setuid_after)),
)

claim = And(
    Implies(And(is_delete, sticky_set, euid != 0, euid != dir_owner, euid != file_owner), Not(allowed)),
    Implies(And(setuid_before, euid != 0), Not(setuid_after)),
)

witness = And(
    sticky_set,
    is_delete,
    euid == 1001,
    dir_owner == 0,
    file_owner == 1000,
    Not(allowed),
    setuid_before,
    Not(setuid_after),
)
mutant = And(setuid_before, euid == 1001, setuid_after)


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
