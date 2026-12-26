"""Verify 8192 B SharedIpcFrame partitions into 256 B, 7848 B, and 88 B."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

FRAME_BYTES = 8192
PATH_BYTES = 256
PAYLOAD_BYTES = 7848
CREDS_BYTES = 88

path_len = Int("path_len")
payload_len = Int("payload_len")
tag_valid = Bool("tag_valid")
accepted = Bool("accepted")
total = Int("total")

domain = And(
    total == PATH_BYTES + PAYLOAD_BYTES + CREDS_BYTES,
    path_len >= 0,
    payload_len >= 0,
    accepted == And(total == FRAME_BYTES, path_len < PATH_BYTES, payload_len <= PAYLOAD_BYTES, tag_valid),
)

mutant_domain = And(
    total == PATH_BYTES + PAYLOAD_BYTES + CREDS_BYTES,
    path_len >= 0,
    payload_len >= 0,
    accepted == (total == FRAME_BYTES),
)

claim = And(
    total == FRAME_BYTES,
    Implies(accepted, And(path_len < PATH_BYTES, payload_len <= PAYLOAD_BYTES, tag_valid)),
)

witness = And(path_len == 16, payload_len == 128, tag_valid, accepted)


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
