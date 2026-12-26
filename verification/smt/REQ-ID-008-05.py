"""Verify Q15 vector quantisation enforces 64..1536 dims and finite norm."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MIN_DIMS = 64
MAX_DIMS = 1536
Q15_MAX = 32767

dims = Int("dims")
all_finite = Bool("all_finite")
nonzero_norm = Bool("nonzero_norm")
comp = Int("comp")
accepted = Bool("accepted")

domain = And(
    accepted == And(dims >= MIN_DIMS, dims <= MAX_DIMS, all_finite, nonzero_norm),
    Implies(accepted, And(comp >= -Q15_MAX, comp <= Q15_MAX)),
)

mutant_domain = And(
    accepted == And(dims >= MIN_DIMS, dims <= MAX_DIMS),
    Implies(accepted, And(comp >= -Q15_MAX, comp <= Q15_MAX)),
)

claim = Implies(
    accepted,
    And(dims >= MIN_DIMS, dims <= MAX_DIMS, all_finite, nonzero_norm, comp >= -Q15_MAX, comp <= Q15_MAX),
)

witness = And(dims == 128, all_finite, nonzero_norm, comp == 16384, accepted)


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
