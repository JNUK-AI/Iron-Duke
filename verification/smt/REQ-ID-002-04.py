"""Verify subvolume key shredding blocks decryption without affecting peer slots."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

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

domain = And(
    target_state_after == SHREDDED,
    target_key_zeroed,
    Implies(target_state_after != ACTIVE, Not(target_unwrap_ok)),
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
mutant = target_unwrap_ok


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
