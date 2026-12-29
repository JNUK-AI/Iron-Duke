"""Verify standard writes bypass CAS lookups while opted-in hits increment reference counts."""

from z3 import And, BitVec, BitVecVal, Bool, Implies, Int, Not, Or, Solver, UGE, ULT, sat, unsat

# DedupStatus enum coverage:

opt_in = Bool("opt_in")
hit = Bool("hit")
index_consulted = Bool("index_consulted")
deduplicated = Bool("deduplicated")
ref_before = BitVec("ref_before", 64)
ref_after = BitVec("ref_after", 64)
alloc_blocks = BitVec("alloc_blocks", 64)

DEDUP_OK = 0
DEDUP_INVALID_CHUNK = 1
DEDUP_OUT_OF_SPACE = 2
DEDUP_REF_OVERFLOW = 3
DEDUP_INDEX_FAILURE = 4
dedup_status = Int("dedup_status")
domain = And(
    Or(dedup_status == 0, dedup_status == 1, dedup_status == 2, dedup_status == 3, dedup_status == 4),
    Implies(
        Not(opt_in),
        And(Not(index_consulted), Not(deduplicated), UGE(alloc_blocks, BitVecVal(1, 64))),
    ),
    Implies(
        And(opt_in, hit),
        And(
            index_consulted,
            deduplicated,
            UGE(ref_before, BitVecVal(1, 64)),
            ULT(ref_before, BitVecVal(0xFFFFFFFFFFFFFFFF, 64)),
            ref_after == ref_before + BitVecVal(1, 64),
            alloc_blocks == BitVecVal(0, 64),
        ),
    ),
    Implies(
        And(opt_in, Not(hit)),
        And(index_consulted, Not(deduplicated), UGE(alloc_blocks, BitVecVal(1, 64))),
    ),
)

mutant_domain = And(
    Implies(
        Not(opt_in),
        And(Not(deduplicated), UGE(alloc_blocks, BitVecVal(1, 64))),
    ),
    Implies(
        And(opt_in, hit),
        And(
            index_consulted,
            deduplicated,
            UGE(ref_before, BitVecVal(1, 64)),
            ULT(ref_before, BitVecVal(0xFFFFFFFFFFFFFFFF, 64)),
            ref_after == ref_before + BitVecVal(1, 64),
            alloc_blocks == BitVecVal(0, 64),
        ),
    ),
    Implies(
        And(opt_in, Not(hit)),
        And(index_consulted, Not(deduplicated), UGE(alloc_blocks, BitVecVal(1, 64))),
    ),
)

claim = And(
    Implies(Not(opt_in), Not(index_consulted)),
    Implies(deduplicated, And(opt_in, ref_after == ref_before + BitVecVal(1, 64))),
    Or(deduplicated, UGE(alloc_blocks, BitVecVal(1, 64))),
)

witness = And(opt_in, hit, ref_before == BitVecVal(1, 64))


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
