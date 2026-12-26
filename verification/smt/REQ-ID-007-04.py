"""Verify Merkle tree diffing skips subtrees sharing identical 256-bit BLAKE3 digests."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Not, Solver, sat, unsat

lhs_blk = BitVec("lhs_blk", 64)
rhs_blk = BitVec("rhs_blk", 64)
lhs_digest = BitVec("lhs_digest", 256)
rhs_digest = BitVec("rhs_digest", 256)
skipped = Bool("skipped")
emitted_deltas = BitVec("emitted_deltas", 64)

domain = And(
    skipped == And(lhs_blk == rhs_blk, lhs_digest == rhs_digest),
    Implies(skipped, emitted_deltas == BitVecVal(0, 64)),
)

mutant_domain = And(
    skipped == (lhs_blk == rhs_blk),
    Implies(skipped, emitted_deltas == BitVecVal(0, 64)),
)

claim = And(
    Implies(And(lhs_blk == rhs_blk, lhs_digest == rhs_digest), And(skipped, emitted_deltas == BitVecVal(0, 64))),
    Implies(lhs_digest != rhs_digest, Not(skipped)),
)

witness = And(
    lhs_blk == BitVecVal(22, 64),
    rhs_blk == BitVecVal(22, 64),
    lhs_digest == BitVecVal(0x1234, 256),
    rhs_digest == BitVecVal(0x1234, 256),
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
