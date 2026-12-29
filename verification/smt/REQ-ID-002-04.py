"""Verify subvolume key shredding blocks decryption without affecting peer slots."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# KeySlotStatus enum coverage:
KEY_SLOT_OK = 0
KEY_SLOT_INVALID_INPUT = 1
KEY_SLOT_STORE_FULL = 2
KEY_SLOT_NOT_FOUND = 3
KEY_SLOT_AUTH_FAILED = 4
KEY_SLOT_SHREDDED = 5

EMPTY = 0
ACTIVE = 1
SHREDDED = 2

target_state_after = Int("target_state_after")
target_key_zeroed = Bool("target_key_zeroed")
target_unwrap_ok = Bool("target_unwrap_ok")
peer_state_before = Int("peer_state_before")
peer_state_after = Int("peer_state_after")
peer_unwrap_before = Bool("peer_unwrap_before")
peer_unwrap_after = Bool("peer_unwrap_after")

key_slot_status = Int("key_slot_status")
domain = And(
    Or(key_slot_status == 0, key_slot_status == 1, key_slot_status == 2, key_slot_status == 3, key_slot_status == 4, key_slot_status == 5),
    target_state_after == SHREDDED,
    target_key_zeroed,
    Implies(target_state_after != ACTIVE, Not(target_unwrap_ok)),
    peer_state_after == peer_state_before,
    peer_unwrap_after == peer_unwrap_before,
    Implies(peer_state_before == EMPTY, Not(peer_unwrap_before)),
    Implies(peer_state_before == SHREDDED, Not(peer_unwrap_before)),
)

mutant_domain = And(
    target_state_after == SHREDDED,
    target_key_zeroed,
    peer_state_after == peer_state_before,
    peer_unwrap_after == peer_unwrap_before,
    Implies(peer_state_before == EMPTY, Not(peer_unwrap_before)),
    Implies(peer_state_before == SHREDDED, Not(peer_unwrap_before)),
)

claim = And(
    Not(target_unwrap_ok),
    target_key_zeroed,
    peer_unwrap_after == peer_unwrap_before,
)
witness = And(peer_state_before == ACTIVE, peer_unwrap_before)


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
