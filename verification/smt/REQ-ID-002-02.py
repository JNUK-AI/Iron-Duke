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

domain = And(
    Implies(
        accepted,
        And(
            valid_parent,
            valid_actual,
            same_identity,
            actual_digest == parent_digest,
        ),
    ),
)

claim = Implies(
    accepted,
    And(
        actual_digest == parent_digest,
        actual_sub == parent_sub,
        actual_blk == parent_blk,
        actual_gen == parent_gen,
        actual_blk < MAX_BLOCKS,
        actual_gen >= 1,
    ),
)

witness = And(accepted, parent_sub == 3, parent_blk == 42, parent_gen == 7)
mutant = And(accepted, actual_blk != parent_blk)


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
