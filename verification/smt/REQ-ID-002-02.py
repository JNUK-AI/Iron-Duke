"""Verify Merkle block verification requires exact identity and digest equality."""

from z3 import And, BitVec, Bool, Implies, Int, Not, Solver, sat, unsat

MAX_BLOCKS = 68719476736

parent_sub = Int("parent_sub")
parent_blk = Int("parent_blk")
parent_gen = Int("parent_gen")
actual_sub = Int("actual_sub")
actual_blk = Int("actual_blk")
actual_gen = Int("actual_gen")
parent_digest = BitVec("parent_digest", 256)
actual_digest = BitVec("actual_digest", 256)
accepted = Bool("accepted")

valid_parent = And(parent_blk >= 0, parent_blk < MAX_BLOCKS, parent_gen >= 1)
valid_actual = And(actual_blk >= 0, actual_blk < MAX_BLOCKS, actual_gen >= 1)
same_identity = And(actual_sub == parent_sub, actual_blk == parent_blk, actual_gen == parent_gen)

domain = Implies(
    accepted,
    And(valid_parent, valid_actual, same_identity, actual_digest == parent_digest),
)

mutant_domain = Implies(
    accepted,
    And(valid_parent, valid_actual, actual_sub == parent_sub, actual_gen == parent_gen, actual_digest == parent_digest),
)

claim = Implies(
    accepted,
    And(
        actual_sub == parent_sub,
        actual_blk == parent_blk,
        actual_gen == parent_gen,
        actual_digest == parent_digest,
    ),
)

witness = And(accepted, parent_sub == 3, parent_blk == 42, parent_gen == 7)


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
