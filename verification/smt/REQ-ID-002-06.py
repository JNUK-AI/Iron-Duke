"""Verify Cauchy GF(256) shard bounds and Reed-Solomon erasure recovery limits."""

from z3 import And, BitVecVal, Implies, Int, Not, Or, Solver, sat, unsat

# ParityStatus enum coverage:
PARITY_OK = 0
PARITY_INVALID_CONFIG = 1
PARITY_NULL_SHARD = 2
PARITY_TOO_MANY_ERASURES = 3
PARITY_SINGULAR_MATRIX = 4

data_shards = Int("data_shards")
parity_shards = Int("parity_shards")
erased_data = Int("erased_data")
erased_parity = Int("erased_parity")
config_valid = Int("config_valid")
reconstruct_ok = Int("reconstruct_ok")

cauchy_checks = [
    BitVecVal(p, 8) ^ BitVecVal(16 + d, 8) != BitVecVal(0, 8)
    for p in range(3)
    for d in range(15)
]
row_distinct = [BitVecVal(a, 8) != BitVecVal(b, 8) for a in range(3) for b in range(a + 1, 3)]
col_distinct = [BitVecVal(16 + a, 8) != BitVecVal(16 + b, 8) for a in range(15) for b in range(a + 1, 15)]

parity_status = Int("parity_status")
domain = And(
    Or(parity_status == 0, parity_status == 1, parity_status == 2, parity_status == 3, parity_status == 4),
    erased_data >= 0,
    erased_parity >= 0,
    Implies(
        config_valid == 1,
        And(data_shards >= 1, data_shards <= 15, parity_shards >= 1, parity_shards <= 3, data_shards + parity_shards <= 16),
    ),
    Implies(
        reconstruct_ok == 1,
        And(config_valid == 1, erased_data <= data_shards, erased_parity <= parity_shards, erased_data + erased_parity <= parity_shards),
    ),
)

mutant_domain = And(
    erased_data >= 0,
    erased_parity >= 0,
    Implies(
        config_valid == 1,
        And(data_shards >= 1, data_shards <= 15, parity_shards >= 1, parity_shards <= 3, data_shards + parity_shards <= 16),
    ),
    Implies(
        reconstruct_ok == 1,
        And(config_valid == 1, erased_data <= data_shards, erased_parity <= parity_shards),
    ),
)

claim = And(
    *cauchy_checks,
    *row_distinct,
    *col_distinct,
    Implies(reconstruct_ok == 1, And(erased_data + erased_parity <= parity_shards, data_shards + parity_shards <= 16)),
)
witness = And(reconstruct_ok == 1, data_shards == 13, parity_shards == 3, erased_data == 2, erased_parity == 1)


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
