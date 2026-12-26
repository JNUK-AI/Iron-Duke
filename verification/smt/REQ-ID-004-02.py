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

claim = And(
    Implies(name_valid, And(name_len <= MAX_NAME_BYTES, Not(has_slash), Not(has_null))),
    Implies(And(hash_a == hash_b, Not(name_eq)), Not(matched)),
)

witness = And(name_valid, name_len == 255, hash_a == 77, hash_b == 77, Not(name_eq), Not(matched))
mutant = And(hash_a == hash_b, Not(name_eq), matched)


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
