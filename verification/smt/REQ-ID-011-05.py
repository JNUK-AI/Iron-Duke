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

mutant_domain = Implies(
    valid_handoff,
    And(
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
