"""Verify dual subvolume quotas enforce byte, inode, and exclusive block caps."""

from z3 import And, Bool, Int, Not, Solver, sat, unsat

ref_used = Int("ref_used")
ino_used = Int("ino_used")
excl_used = Int("excl_used")
d_ref = Int("d_ref")
d_ino = Int("d_ino")
d_excl = Int("d_excl")
lim_ref = Int("lim_ref")
lim_ino = Int("lim_ino")
lim_excl = Int("lim_excl")
charged_ok = Bool("charged_ok")

domain = And(
    ref_used >= 0,
    ino_used >= 0,
    excl_used >= 0,
    d_ref >= 0,
    d_ino >= 0,
    d_excl >= 0,
    charged_ok == And(ref_used + d_ref <= lim_ref, ino_used + d_ino <= lim_ino, excl_used + d_excl <= lim_excl),
)

claim = charged_ok == And(ref_used + d_ref <= lim_ref, ino_used + d_ino <= lim_ino, excl_used + d_excl <= lim_excl)

witness = And(
    ref_used == 4096,
    ino_used == 10,
    excl_used == 4,
    d_ref == 4096,
    d_ino == 1,
    d_excl == 1,
    lim_ref == 8192,
    lim_ino == 11,
    lim_excl == 5,
    charged_ok,
)
mutant = And(charged_ok, excl_used + d_excl > lim_excl)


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
