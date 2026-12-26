"""Verify inline 256 B and spilled 65536 B bounds for typed attributes."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MAX_INLINE = 256
MAX_SPILLED = 65536

value_len = Int("value_len")
spilled = Bool("spilled")
finite_float = Bool("finite_float")
is_float = Bool("is_float")
accepted = Bool("accepted")

domain = And(
    value_len >= 0,
    accepted == And(value_len <= MAX_SPILLED, Implies(Not(spilled), value_len <= MAX_INLINE), Implies(is_float, finite_float)),
)

mutant_domain = And(
    value_len >= 0,
    accepted == (value_len <= MAX_SPILLED),
)

claim = And(
    Implies(And(accepted, Not(spilled)), value_len <= MAX_INLINE),
    Implies(And(accepted, is_float), finite_float),
    Implies(accepted, value_len <= MAX_SPILLED),
)

witness = And(value_len == 64, Not(spilled), is_float, finite_float, accepted)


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
