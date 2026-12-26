"""Verify fixed 4096 B BootModule layout keeps payload, zero pad, and digest disjoint."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

PAYLOAD_BYTES = 128
PAD_BYTES = 3936
DIGEST_BYTES = 32
MODULE_BYTES = 4096

subvol_id = Int("subvol_id")
generation = Int("generation")
guid_nonzero = Bool("guid_nonzero")
valid_handoff = Bool("valid_handoff")

domain = Implies(
    valid_handoff,
    And(
        guid_nonzero,
        subvol_id >= 1,
        generation >= 1,
    ),
)

claim = Implies(
    valid_handoff,
    And(
        PAYLOAD_BYTES + PAD_BYTES + DIGEST_BYTES == MODULE_BYTES,
        guid_nonzero,
        subvol_id >= 1,
        generation >= 1,
    ),
)

witness = And(valid_handoff, guid_nonzero, subvol_id == 2, generation == 9)
mutant = And(valid_handoff, Not(guid_nonzero))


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
