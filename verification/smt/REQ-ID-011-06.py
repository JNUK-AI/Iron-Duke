"""Verify boot RAID-Z1 shard verification derives block IDs from stripe index and positive generation."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

OK = 0
INVALID_MEDIA = 1
UNSUPPORTED_BLOCK_SIZE = 2
OUT_OF_PARTITION_BOUNDS = 3
FIRMWARE_IO_ERROR = 4
QUORUM_LOST = 5

status = Int("status")
subvol_id = Int("subvol_id")
stripe_idx = Int("stripe_idx")
data_shard = Int("data_shard")
generation = Int("generation")
verified_block_id = Int("verified_block_id")
digest_ok = Bool("digest_ok")

status_domain = Or(
    status == OK,
    status == INVALID_MEDIA,
    status == UNSUPPORTED_BLOCK_SIZE,
    status == OUT_OF_PARTITION_BOUNDS,
    status == FIRMWARE_IO_ERROR,
    status == QUORUM_LOST,
)

domain = And(
    status_domain,
    subvol_id >= 1,
    stripe_idx >= 0,
    data_shard >= 0,
    data_shard <= 1,
    generation >= 0,
    verified_block_id == (stripe_idx * 2 + data_shard),
    (status == OK) == And(generation >= 1, digest_ok, verified_block_id == (stripe_idx * 2 + data_shard)),
)

mutant_domain = And(
    status_domain,
    subvol_id >= 1,
    stripe_idx >= 0,
    data_shard >= 0,
    data_shard <= 1,
    generation >= 0,
    verified_block_id == stripe_idx,
    (status == OK) == And(digest_ok, verified_block_id == stripe_idx),
)

claim = Implies(
    status == OK,
    And(generation >= 1, verified_block_id == (stripe_idx * 2 + data_shard)),
)

witness = And(
    subvol_id == 7,
    stripe_idx == 3,
    data_shard == 1,
    generation == 5,
    verified_block_id == 7,
    digest_ok,
    status == OK,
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
