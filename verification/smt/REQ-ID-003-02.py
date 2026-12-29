"""Verify shadow B+tree enforces depth <= 8 and strictly newer shadow generations."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# TreeStatus enum coverage:

MAX_LEVELS = 8

root_level = Int("root_level")
committed_gen = Int("committed_gen")
next_gen = Int("next_gen")
old_block = Int("old_block")
new_block = Int("new_block")
mutation_ok = Bool("mutation_ok")

TREE_OK = 0
TREE_INVALID_ARGS = 1
TREE_NOT_FOUND = 2
TREE_DEPTH_EXCEEDED = 3
TREE_OUT_OF_SPACE = 4
TREE_CORRUPT_NODE = 5
TREE_OVERWRITE_REJECTED = 6
tree_status = Int("tree_status")

domain = And(
    Or(
        tree_status == TREE_OK,
        tree_status == TREE_INVALID_ARGS,
        tree_status == TREE_NOT_FOUND,
        tree_status == TREE_DEPTH_EXCEEDED,
        tree_status == TREE_OUT_OF_SPACE,
        tree_status == TREE_CORRUPT_NODE,
        tree_status == TREE_OVERWRITE_REJECTED,
    ),
    Implies(
        mutation_ok,
        And(
            root_level >= 0,
            root_level < MAX_LEVELS,
            committed_gen >= 0,
            next_gen > committed_gen,
            old_block >= 0,
            new_block >= 18,
            new_block != old_block,
            tree_status == TREE_OK,
        ),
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
