"""Verify provenance ledger enforces monotonic sequence and prev digest links."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# LedgerVerifyStatus enum coverage:

head_seq = Int("head_seq")
rec_seq = Int("rec_seq")
prev_matches = Bool("prev_matches")
accepted = Bool("accepted")
next_head_seq = Int("next_head_seq")

LEDGER_OK = 0
LEDGER_INVALID_ARGS = 1
LEDGER_FULL = 2
LEDGER_SEQUENCE_MISMATCH = 3
LEDGER_CHAIN_BROKEN = 4
LEDGER_CORRUPT_RECORD = 5
ledger_status = Int("ledger_status")
domain = And(
    Or(ledger_status == 0, ledger_status == 1, ledger_status == 2, ledger_status == 3, ledger_status == 4, ledger_status == 5),
    head_seq >= 0,
    accepted == And(rec_seq == head_seq + 1, prev_matches),
    next_head_seq == head_seq + 1,
)

mutant_domain = And(
    head_seq >= 0,
    accepted == (rec_seq >= head_seq),
    next_head_seq == head_seq + 1,
)

claim = And(
    Implies(accepted, And(rec_seq == next_head_seq, prev_matches)),
    Implies(Not(prev_matches), Not(accepted)),
)

witness = And(head_seq == 3, rec_seq == 4, prev_matches, accepted)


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
