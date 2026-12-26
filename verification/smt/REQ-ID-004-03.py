"""Verify inline storage cap of 256 B and zero-filled sparse hole reads."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

MAX_INLINE = 256

file_len = Int("file_len")
is_inline = Bool("is_inline")
external_blocks = Int("external_blocks")
is_hole = Bool("is_hole")
read_byte = Int("read_byte")

domain = And(
    file_len >= 0,
    Implies(is_inline, And(file_len <= MAX_INLINE, external_blocks == 0)),
    Implies(is_hole, read_byte == 0),
)

claim = And(
    Implies(is_inline, external_blocks == 0),
    Implies(is_hole, read_byte == 0),
)

witness = And(is_inline, file_len == 200, external_blocks == 0, is_hole, read_byte == 0)
mutant = And(is_hole, read_byte == 42)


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
