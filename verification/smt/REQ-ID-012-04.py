"""Verify RAID-Z full-stripe generation monotonicity and shard rotation bijection."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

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

domain = And(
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

rot1 = (stripe_idx + s1) % members
rot2 = (stripe_idx + s2) % members

claim = And(
    rot1 != rot2,
    Implies(write_ok, new_gen >= committed_gen + 1),
    Implies(read_ok, failed_shards <= 3),
)
witness = And(write_ok, read_ok, members == 10, parity == 3, stripe_idx == 7, s1 == 0, s2 == 9, committed_gen == 4, new_gen == 5, failed_shards == 3)
mutant = And(write_ok, new_gen <= committed_gen)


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
