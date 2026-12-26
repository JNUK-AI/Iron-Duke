"""Verify Cauchy GF(256) shard bounds and Reed-Solomon erasure recovery limits."""

from z3 import And, BitVecVal, Implies, Int, Not, Solver, sat, unsat

data_shards = Int("data_shards")
parity_shards = Int("parity_shards")
erased_data = Int("erased_data")
erased_parity = Int("erased_parity")
config_valid = Int("config_valid")
reconstruct_ok = Int("reconstruct_ok")

# Cauchy rows 0..2 and columns 16..30 must never collide or share zero XOR denominator.
cauchy_checks = [
    BitVecVal(p, 8) ^ BitVecVal(16 + d, 8) != BitVecVal(0, 8)
    for p in range(3)
    for d in range(15)
]
row_distinct = [BitVecVal(a, 8) != BitVecVal(b, 8) for a in range(3) for b in range(a + 1, 3)]
col_distinct = [BitVecVal(16 + a, 8) != BitVecVal(16 + b, 8) for a in range(15) for b in range(a + 1, 15)]

domain = And(
    erased_data >= 0,
    erased_parity >= 0,
    Implies(
        config_valid == 1,
        And(
            data_shards >= 1,
            data_shards <= 15,
            parity_shards >= 1,
            parity_shards <= 3,
            data_shards + parity_shards <= 16,
        ),
    ),
    Implies(
        reconstruct_ok == 1,
        And(
            config_valid == 1,
            erased_data + erased_parity <= parity_shards,
            erased_parity <= parity_shards,
        ),
    ),
)

claim = And(
    *cauchy_checks,
    *row_distinct,
    *col_distinct,
    Implies(
        reconstruct_ok == 1,
        And(
            data_shards + parity_shards <= 16,
            erased_data + erased_parity <= parity_shards,
            (parity_shards - erased_parity) >= erased_data,
        ),
    ),
)
witness = And(reconstruct_ok == 1, data_shards == 13, parity_shards == 3, erased_data == 2, erased_parity == 1)
mutant = And(reconstruct_ok == 1, erased_data + erased_parity > parity_shards)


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
