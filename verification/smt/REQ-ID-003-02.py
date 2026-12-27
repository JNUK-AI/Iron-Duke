"""Verify shadow B+tree enforces depth <= 8 and strictly newer shadow generations."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

# TreeStatus enum coverage:
TREE_STATUSES = ("Ok", "InvalidArgs", "NotFound", "DepthExceeded", "OutOfSpace", "CorruptNode", "OverwriteRejected")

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
        old_block >= 0,
        new_block >= 18,
        new_block != old_block,
    ),
)

mutant_domain = Implies(
    mutation_ok,
    And(
        root_level >= 0,
        root_level < MAX_LEVELS,
        committed_gen >= 0,
        next_gen >= committed_gen,
        old_block >= 0,
        new_block >= 18,
        new_block != old_block,
    ),
)

claim = Implies(
    mutation_ok,
    And(
        root_level <= MAX_LEVELS - 1,
        next_gen >= committed_gen + 1,
        new_block != old_block,
    ),
)

witness = And(mutation_ok, root_level == 7, committed_gen == 4, next_gen == 5, old_block == 20, new_block == 21)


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
