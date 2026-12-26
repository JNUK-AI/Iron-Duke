"""Verify mount recovery selects the valid slot bearing the highest generation."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

v0 = Bool("v0")
v1 = Bool("v1")
v2 = Bool("v2")
v3 = Bool("v3")
g0 = Int("g0")
g1 = Int("g1")
g2 = Int("g2")
g3 = Int("g3")
has_valid = Bool("has_valid")
best_gen = Int("best_gen")

domain = And(
    g0 >= 1,
    g1 >= 1,
    g2 >= 1,
    g3 >= 1,
    has_valid == Or(v0, v1, v2, v3),
    Implies(v0, best_gen >= g0),
    Implies(v1, best_gen >= g1),
    Implies(v2, best_gen >= g2),
    Implies(v3, best_gen >= g3),
    Implies(
        has_valid,
        Or(
            And(v0, best_gen == g0),
            And(v1, best_gen == g1),
            And(v2, best_gen == g2),
            And(v3, best_gen == g3),
        ),
    ),
)

mutant_domain = And(
    g0 >= 1,
    g1 >= 1,
    g2 >= 1,
    g3 >= 1,
    has_valid == Or(v0, v1, v2, v3),
    Implies(
        has_valid,
        Or(
            And(v0, best_gen == g0),
            And(v1, best_gen == g1),
            And(v2, best_gen == g2),
            And(v3, best_gen == g3),
        ),
    ),
)

claim = Implies(
    has_valid,
    And(
        Implies(v0, best_gen >= g0),
        Implies(v1, best_gen >= g1),
        Implies(v2, best_gen >= g2),
        Implies(v3, best_gen >= g3),
        Or(
            And(v0, best_gen == g0),
            And(v1, best_gen == g1),
            And(v2, best_gen == g2),
            And(v3, best_gen == g3),
        ),
    ),
)

witness = And(
    v0,
    Not(v1),
    v2,
    v3,
    g0 == 4,
    g1 == 99,
    g2 == 6,
    g3 == 5,
    best_gen == 6,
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
