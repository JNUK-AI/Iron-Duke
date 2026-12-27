"""Verify dual subvolume quotas enforce byte, inode, and exclusive block caps."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

# QuotaStatus enum coverage:
QUOTA_STATUSES = ("Ok", "InvalidArgs", "NotFound", "QuotaExceeded", "TableFull", "Underflow")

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
next_ref = Int("next_ref")
next_ino = Int("next_ino")
next_excl = Int("next_excl")

domain = And(
    ref_used >= 0,
    ino_used >= 0,
    excl_used >= 0,
    ref_used <= lim_ref,
    ino_used <= lim_ino,
    excl_used <= lim_excl,
    d_ref >= 0,
    d_ino >= 0,
    d_excl >= 0,
    charged_ok == And(ref_used + d_ref <= lim_ref, ino_used + d_ino <= lim_ino, excl_used + d_excl <= lim_excl),
    next_ref == If(charged_ok, ref_used + d_ref, ref_used),
    next_ino == If(charged_ok, ino_used + d_ino, ino_used),
    next_excl == If(charged_ok, excl_used + d_excl, excl_used),
)

mutant_domain = And(
    ref_used >= 0,
    ino_used >= 0,
    excl_used >= 0,
    ref_used <= lim_ref,
    ino_used <= lim_ino,
    excl_used <= lim_excl,
    d_ref >= 0,
    d_ino >= 0,
    d_excl >= 0,
    charged_ok == And(ref_used + d_ref <= lim_ref, ino_used + d_ino <= lim_ino),
    next_ref == If(charged_ok, ref_used + d_ref, ref_used),
    next_ino == If(charged_ok, ino_used + d_ino, ino_used),
    next_excl == If(charged_ok, excl_used + d_excl, excl_used),
)

claim = And(
    next_ref <= lim_ref,
    next_ino <= lim_ino,
    next_excl <= lim_excl,
    Implies(Not(charged_ok), And(next_ref == ref_used, next_ino == ino_used, next_excl == excl_used)),
)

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
