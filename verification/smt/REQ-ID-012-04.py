"""Verify RAID-Z full-stripe generation monotonicity and shard rotation bijection."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# RaidZStatus enum coverage:
RAIDZ_OK = 0
RAIDZ_RECONSTRUCTED = 1
RAIDZ_INVALID_PROFILE = 2
RAIDZ_NULL_SHARD = 3
RAIDZ_WRITE_HOLE_REJECTED = 4
RAIDZ_TOO_MANY_FAILURES = 5

members = Int("members")
parity = Int("parity")
stripe_idx = Int("stripe_idx")
s1 = Int("s1")
s2 = Int("s2")
q1 = Int("q1")
q2 = Int("q2")
rot1 = Int("rot1")
rot2 = Int("rot2")
committed_gen = Int("committed_gen")
new_gen = Int("new_gen")
failed_shards = Int("failed_shards")
raidz_status = Int("raidz_status")
write_ok = Bool("write_ok")
read_ok = Bool("read_ok")

domain = And(
    Or(
        raidz_status == RAIDZ_OK,
        raidz_status == RAIDZ_RECONSTRUCTED,
        raidz_status == RAIDZ_INVALID_PROFILE,
        raidz_status == RAIDZ_NULL_SHARD,
        raidz_status == RAIDZ_WRITE_HOLE_REJECTED,
        raidz_status == RAIDZ_TOO_MANY_FAILURES,
    ),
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
    rot1 == (stripe_idx + s1) - members * q1,
    rot1 >= 0,
    rot1 < members,
    rot2 == (stripe_idx + s2) - members * q2,
    rot2 >= 0,
    rot2 < members,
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
    rot1 == (stripe_idx + s1) - members * q1,
    rot1 >= 0,
    rot1 < members,
    rot2 == (stripe_idx + s2) - members * q2,
    rot2 >= 0,
    rot2 < members,
    Implies(write_ok, And(committed_gen >= 0, new_gen >= committed_gen)),
    Implies(read_ok, And(failed_shards >= 0, failed_shards <= parity)),
)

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
    q1 == 0,
    q2 == 1,
    rot1 == 7,
    rot2 == 6,
    committed_gen == 4,
    new_gen == 5,
    failed_shards == 3,
)


def check_case(name: str, active_domain, expr, expected, member_val: int) -> None:
    """Solve one constant-divisor linear integer arithmetic case under Z3."""
    solver = Solver()
    solver.add(members == member_val, active_domain, expr)
    actual = solver.check()
    if actual != expected:
        raise RuntimeError(f"{name} (m={member_val}): expected {expected}, got {actual}")


def main() -> None:
    """Execute soundness, witness, and relaxed mutant checks across pool widths 2 to 16."""
    for member_val in range(2, 17):
        check_case("counterexample", domain, Not(claim), unsat, member_val)
        check_case("mutant_breaks_claim", mutant_domain, Not(claim), sat, member_val)
        check_case("mutant_feasible", mutant_domain, claim, sat, member_val)
    check_case("witness", domain, And(claim, witness), sat, 10)


if __name__ == "__main__":
    main()
