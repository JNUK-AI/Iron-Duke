"""Verify RAID-Z full-stripe generation monotonicity and shard rotation bijection."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# RaidZStatus enum coverage:

members = Int("members")
parity = Int("parity")
stripe_idx = Int("stripe_idx")
s1 = Int("s1")
s2 = Int("s2")
committed_gen = Int("committed_gen")
new_gen = Int("new_gen")
failed_shards = Int("failed_shards")
write_ok = Bool("write_ok")
read_ok = Bool("read_ok")

RAIDZ_OK = 0
RAIDZ_RECONSTRUCTED = 1
RAIDZ_INVALID_PROFILE = 2
RAIDZ_NULL_SHARD = 3
RAIDZ_WRITE_HOLE_REJECTED = 4
RAIDZ_TOO_MANY_FAILURES = 5
raidz_status = Int("raidz_status")
domain = And(
    Or(raidz_status == 0, raidz_status == 1, raidz_status == 2, raidz_status == 3, raidz_status == 4, raidz_status == 5),
    members >= 2,
    members <= 16,
    parity >= 1,
    parity <= 3,
    stripe_idx >= 0,
    s1 >= 0,
    s1 < members,
    s2 >= 0,
    s2 < members,
    s1 != s2,
    Implies(write_ok, And(committed_gen >= 0, new_gen > committed_gen)),
    Implies(read_ok, And(failed_shards >= 0, failed_shards <= parity)),
)

mutant_domain = And(
    members >= 2,
    members <= 16,
    parity >= 1,
    parity <= 3,
    stripe_idx >= 0,
    s1 >= 0,
    s1 < members,
    s2 >= 0,
    s2 < members,
    s1 != s2,
    Implies(write_ok, And(committed_gen >= 0, new_gen >= committed_gen)),
    Implies(read_ok, And(failed_shards >= 0, failed_shards <= parity)),
)

rot1 = (stripe_idx + s1) % members
rot2 = (stripe_idx + s2) % members

claim = And(
    rot1 != rot2,
    Implies(write_ok, new_gen >= committed_gen + 1),
    Implies(read_ok, failed_shards <= 3),
)
witness = And(
    write_ok,
    read_ok,
    members == 10,
    parity == 3,
    stripe_idx == 7,
    s1 == 0,
    s2 == 9,
    committed_gen == 4,
    new_gen == 5,
    failed_shards == 3,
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
