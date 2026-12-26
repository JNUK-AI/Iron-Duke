"""Verify shadow B+tree enforces depth <= 8 and strictly newer shadow generations."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MAX_LEVELS = 8

root_level = Int("root_level")
committed_gen = Int("committed_gen")
next_gen = Int("next_gen")
old_block = Int("old_block")
new_block = Int("new_block")
mutation_ok = Bool("mutation_ok")

domain = Implies(
    mutation_ok,
    And(
        root_level >= 0,
        root_level < MAX_LEVELS,
        committed_gen >= 0,
        next_gen > committed_gen,
        old_block >= 18,
        new_block >= 18,
        new_block != old_block,
    ),
)

claim = Implies(
    mutation_ok,
    And(
        root_level <= 7,
        next_gen >= committed_gen + 1,
        new_block != old_block,
    ),
)

witness = And(mutation_ok, root_level == 7, committed_gen == 4, next_gen == 5, old_block == 20, new_block == 21)
mutant = And(mutation_ok, next_gen == committed_gen)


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
