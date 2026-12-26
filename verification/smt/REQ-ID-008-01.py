"""Verify provenance record wire format binds required fields inside 200 B."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

WIRE_BYTES = 200

subvol_id = Int("subvol_id")
run_id = Int("run_id")
seq = Int("seq")
header_bytes = Int("header_bytes")
digest_count = Int("digest_count")
encoded_ok = Bool("encoded_ok")
total_bytes = Int("total_bytes")

domain = And(
    header_bytes == 40,
    digest_count == 5,
    total_bytes == header_bytes + digest_count * 32,
    encoded_ok == And(subvol_id > 0, run_id > 0, seq > 0, total_bytes == WIRE_BYTES),
)

mutant_domain = And(
    header_bytes == 40,
    digest_count == 5,
    total_bytes == header_bytes + digest_count * 32,
    encoded_ok == (total_bytes == WIRE_BYTES),
)

claim = And(
    total_bytes == WIRE_BYTES,
    Implies(encoded_ok, And(subvol_id > 0, run_id > 0, seq > 0)),
)

witness = And(subvol_id == 1, run_id == 7, seq == 1, encoded_ok)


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
