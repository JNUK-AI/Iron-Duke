"""Verify mirror and stripe routing maps logical blocks within member bounds."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

members = Int("members")
member_blocks = Int("member_blocks")
logical_block = Int("logical_block")
physical_block = Int("physical_block")
pair_idx = Int("pair_idx")
m0 = Int("m0")
m1 = Int("m1")
routed_ok = Bool("routed_ok")

pairs = members / 2
domain = Implies(
    routed_ok,
    And(
        members >= 4,
        members <= 16,
        members % 2 == 0,
        member_blocks >= 256,
        member_blocks <= 68719476736,
        logical_block >= 0,
        logical_block < pairs * member_blocks,
        pair_idx == logical_block % pairs,
        physical_block == logical_block / pairs,
        m0 == pair_idx * 2,
        m1 == pair_idx * 2 + 1,
    ),
)

mutant_domain = Implies(
    routed_ok,
    And(
        members >= 4,
        members <= 16,
        members % 2 == 0,
        member_blocks >= 256,
        member_blocks <= 68719476736,
        logical_block >= 0,
        logical_block < pairs * member_blocks,
        pair_idx == logical_block % pairs,
        physical_block == logical_block / pairs,
        m0 == pair_idx * 2,
        m1 == pair_idx * 2,
    ),
)

claim = Implies(
    routed_ok,
    And(
        physical_block >= 0,
        physical_block < member_blocks,
        m0 >= 0,
        m0 < members,
        m1 >= 0,
        m1 < members,
        m0 != m1,
    ),
)
witness = And(routed_ok, members == 8, member_blocks == 1024, logical_block == 17)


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
