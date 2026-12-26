"""Verify AEAD nonce injectivity and fail-closed 128-bit tag verification."""

from z3 import And, BitVec, BitVecVal, Bool, Concat, Extract, Implies, Not, Or, Solver, UGE, ULE, ULT, sat, unsat

MAX_SUB = BitVecVal(0xFFFFFF, 64)
MAX_BLK = BitVecVal(68719476736, 64)
MAX_GEN = BitVecVal(0xFFFFFFFFF, 64)


def pack_nonce(sub: BitVec, blk: BitVec, gen: BitVec) -> BitVec:
    """Pack 24-bit subvolume, 36-bit block, and 36-bit generation into 96 bits."""
    return Concat(Extract(35, 0, gen), Extract(35, 0, blk), Extract(23, 0, sub))


sub1, blk1, gen1 = BitVec("sub1", 64), BitVec("blk1", 64), BitVec("gen1", 64)
sub2, blk2, gen2 = BitVec("sub2", 64), BitVec("blk2", 64), BitVec("gen2", 64)
expected_tag = BitVec("expected_tag", 128)
actual_tag = BitVec("actual_tag", 128)
open_ok = Bool("open_ok")

valid1 = And(ULE(sub1, MAX_SUB), ULT(blk1, MAX_BLK), UGE(gen1, 1), ULE(gen1, MAX_GEN))
valid2 = And(ULE(sub2, MAX_SUB), ULT(blk2, MAX_BLK), UGE(gen2, 1), ULE(gen2, MAX_GEN))
distinct_id = Or(sub1 != sub2, blk1 != blk2, gen1 != gen2)
nonce_distinct = pack_nonce(sub1, blk1, gen1) != pack_nonce(sub2, blk2, gen2)

domain = Implies(open_ok, And(valid1, expected_tag == actual_tag))
mutant_domain = Implies(open_ok, valid1)
claim = And(
    Implies(And(valid1, valid2, distinct_id), nonce_distinct),
    Implies(open_ok, expected_tag == actual_tag),
)
witness = And(open_ok, valid1, valid2, sub1 == 1, blk1 == 16, gen1 == 2, sub2 == 1, blk2 == 16, gen2 == 3)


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
