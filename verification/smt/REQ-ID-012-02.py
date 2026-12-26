"""Verify split metadata and data RAID profile policy bounds up to 16 drives."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

SINGLE, JBOD, RAID0, RAID1, RAID10, RAIDZ1, RAIDZ2, RAIDZ3 = range(8)


def min_devices(profile: Int) -> Int:
    """Return minimum member drive count required for a RAID profile."""
    return If(
        profile == SINGLE, 1,
        If(profile == JBOD, 1,
           If(profile == RAID0, 2,
              If(profile == RAID1, 2,
                 If(profile == RAID10, 4,
                    If(profile == RAIDZ1, 2,
                       If(profile == RAIDZ2, 3, 4)))))))


def profile_valid(profile: Int, members: Int) -> Bool:
    """Return Z3 constraint expressing compatibility of profile with members."""
    return And(
        profile >= 0,
        profile <= 7,
        members >= 1,
        members <= 16,
        members >= min_devices(profile),
        Implies(profile == SINGLE, members == 1),
        Implies(profile == RAID10, members % 2 == 0),
    )


meta_p = Int("meta_profile")
data_p = Int("data_profile")
members = Int("members")
policy_ok = Bool("policy_ok")

domain = Implies(policy_ok, And(profile_valid(meta_p, members), profile_valid(data_p, members)))
claim = Implies(
    policy_ok,
    And(
        members >= 1,
        members <= 16,
        Implies(meta_p == RAIDZ3, members >= 4),
        Implies(data_p == RAID10, members % 2 == 0),
        Implies(data_p == SINGLE, members == 1),
    ),
)
witness = And(policy_ok, meta_p == RAID1, data_p == RAIDZ2, members == 6)
mutant = And(policy_ok, data_p == RAIDZ3, members < 4)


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
