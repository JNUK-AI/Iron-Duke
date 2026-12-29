"""Verify directory B+tree clears mirrored raw filename slots on shadow-backed removal."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_NAME = 1
NOT_FOUND = 2
ALREADY_EXISTS = 3
DIRECTORY_FULL = 4
CORRUPT_WIRE = 5

status = Int("status")
active_slots_before = Int("active_slots_before")
active_slots_after = Int("active_slots_after")
mirror_active_before = Bool("mirror_active_before")
mirror_active_after = Bool("mirror_active_after")
name_match = Bool("name_match")
hash_match = Bool("hash_match")
slot_matched = Bool("slot_matched")

domain = And(
    Or(
        status == OK,
        status == INVALID_NAME,
        status == NOT_FOUND,
        status == ALREADY_EXISTS,
        status == DIRECTORY_FULL,
        status == CORRUPT_WIRE,
    ),
    active_slots_before >= 0,
    active_slots_before <= 64,
    slot_matched == And(mirror_active_before, name_match, hash_match),
    Implies(slot_matched, active_slots_before >= 1),
    Implies(
        And(status == OK, slot_matched),
        And(Not(mirror_active_after), active_slots_after == active_slots_before - 1),
    ),
    Implies(
        Or(status != OK, Not(slot_matched)),
        And(mirror_active_after == mirror_active_before, active_slots_after == active_slots_before),
    ),
)

mutant_domain = And(
    Or(
        status == OK,
        status == INVALID_NAME,
        status == NOT_FOUND,
        status == ALREADY_EXISTS,
        status == DIRECTORY_FULL,
        status == CORRUPT_WIRE,
    ),
    active_slots_before >= 0,
    active_slots_before <= 64,
    active_slots_after >= 0,
    active_slots_after <= active_slots_before,
    slot_matched == And(mirror_active_before, name_match, hash_match),
)

claim = And(
    active_slots_after <= active_slots_before,
    Implies(
        And(status == OK, name_match, hash_match),
        Or(Not(mirror_active_before), And(Not(mirror_active_after), active_slots_after < active_slots_before)),
    ),
)
witness = And(
    status == OK,
    active_slots_before == 2,
    active_slots_after == 1,
    mirror_active_before,
    Not(mirror_active_after),
    name_match,
    hash_match,
    slot_matched,
)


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
