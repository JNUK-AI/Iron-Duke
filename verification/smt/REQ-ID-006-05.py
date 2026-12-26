"""Verify shared tensor windows remain read-only, non-executable, Merkle-verified, and bounded."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, UGE, ULE, sat, unsat

prot = BitVec("prot", 32)
byte_len = BitVec("byte_len", 64)
client_after = BitVec("client_after", 64)
client_quota = BitVec("client_quota", 64)
global_after = BitVec("global_after", 64)
global_quota = BitVec("global_quota", 64)
merkle_ok = Bool("merkle_ok")
exported = Bool("exported")

domain = Implies(
    exported,
    And(
        prot == BitVecVal(1, 32),
        UGE(byte_len, BitVecVal(1, 64)),
        ULE(byte_len, BitVecVal(4194304, 64)),
        ULE(client_after, client_quota),
        ULE(global_after, global_quota),
        merkle_ok,
    ),
)

mutant_domain = Implies(
    exported,
    And(
        UGE(byte_len, BitVecVal(1, 64)),
        ULE(byte_len, BitVecVal(4194304, 64)),
        ULE(client_after, client_quota),
        ULE(global_after, global_quota),
        merkle_ok,
    ),
)

claim = Implies(
    exported,
    And(
        (prot & BitVecVal(6, 32)) == BitVecVal(0, 32),
        ULE(byte_len, BitVecVal(4194304, 64)),
        ULE(client_after, client_quota),
        ULE(global_after, global_quota),
        merkle_ok,
    ),
)

witness = And(
    exported,
    prot == BitVecVal(1, 32),
    byte_len == BitVecVal(65536, 64),
    client_after == BitVecVal(65536, 64),
    client_quota == BitVecVal(16777216, 64),
    global_after == BitVecVal(65536, 64),
    global_quota == BitVecVal(67108864, 64),
    merkle_ok,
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
