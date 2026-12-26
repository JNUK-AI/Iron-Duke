"""Verify directory name bounds, slash/null rejection, and collision-safe matching."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MAX_NAME_BYTES = 255

name_len = Int("name_len")
has_slash = Bool("has_slash")
has_null = Bool("has_null")
hash_a = Int("hash_a")
hash_b = Int("hash_b")
name_eq = Bool("name_eq")
name_valid = Bool("name_valid")
matched = Bool("matched")

domain = And(
    Implies(
        name_valid,
        And(
            name_len >= 1,
            name_len <= MAX_NAME_BYTES,
            Not(has_slash),
            Not(has_null),
        ),
    ),
    Implies(matched, And(hash_a == hash_b, name_eq)),
)

mutant_domain = And(
    Implies(
        name_valid,
        And(
            name_len >= 1,
            name_len <= MAX_NAME_BYTES,
            Not(has_slash),
            Not(has_null),
        ),
    ),
    Implies(matched, hash_a == hash_b),
)

claim = And(
    Implies(name_valid, And(name_len <= MAX_NAME_BYTES, Not(has_slash), Not(has_null))),
    Implies(And(hash_a == hash_b, Not(name_eq)), Not(matched)),
)

witness = And(name_valid, name_len == 255, hash_a == 77, hash_b == 77, Not(name_eq), Not(matched))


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
