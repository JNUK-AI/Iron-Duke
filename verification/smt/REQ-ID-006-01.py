"""Verify CAS digest index bounds chunks to aligned 4096 B through 64 kB extents."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, UGE, ULE, sat, unsat

byte_len = BitVec("byte_len", 64)
block_count = BitVec("block_count", 64)
stored_digest = BitVec("stored_digest", 256)
query_digest = BitVec("query_digest", 256)
accepted = Bool("accepted")

domain = Implies(
    accepted,
    And(
        UGE(byte_len, BitVecVal(4096, 64)),
        ULE(byte_len, BitVecVal(65536, 64)),
        (byte_len & BitVecVal(4095, 64)) == BitVecVal(0, 64),
        block_count == (byte_len >> BitVecVal(12, 64)),
        stored_digest == query_digest,
    ),
)

mutant_domain = Implies(
    accepted,
    And(
        UGE(byte_len, BitVecVal(4096, 64)),
        (byte_len & BitVecVal(4095, 64)) == BitVecVal(0, 64),
        block_count == (byte_len >> BitVecVal(12, 64)),
        stored_digest == query_digest,
    ),
)

claim = Implies(
    accepted,
    And(
        UGE(block_count, BitVecVal(1, 64)),
        ULE(block_count, BitVecVal(16, 64)),
        stored_digest == query_digest,
    ),
)

witness = And(
    accepted,
    byte_len == BitVecVal(16384, 64),
    block_count == BitVecVal(4, 64),
    stored_digest == BitVecVal(0xABCD, 256),
    query_digest == BitVecVal(0xABCD, 256),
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
