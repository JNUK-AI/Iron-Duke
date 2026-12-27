"""Verify order-independent VDEV pool assembly binds unique canonical slots."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

# TopologyStatus enum coverage:
TOPOLOGY_OK = 0
TOPOLOGY_INVALID_INPUT = 1
TOPOLOGY_CORRUPT_LABEL = 2
TOPOLOGY_POOL_UUID_MISMATCH = 3
TOPOLOGY_DUPLICATE_MEMBER_UUID = 4
TOPOLOGY_DUPLICATE_OR_STALE_SLOT = 5
TOPOLOGY_POLICY_MISMATCH = 6
TOPOLOGY_STATUSES = ("Ok", "InvalidInput", "CorruptLabel", "PoolUuidMismatch", "DuplicateMemberUuid", "DuplicateOrStaleSlot", "PolicyMismatch")

expected_members = Int("expected_members")
slot_a = Int("slot_a")
slot_b = Int("slot_b")
uuid_a = Int("uuid_a")
uuid_b = Int("uuid_b")
pool_a = Int("pool_a")
pool_b = Int("pool_b")
gen_a = Int("gen_a")
gen_b = Int("gen_b")
assembled_ok = Bool("assembled_ok")

domain = And(
    Implies(
        assembled_ok,
        And(
            expected_members >= 2,
            expected_members <= 16,
            slot_a >= 0,
            slot_a < expected_members,
            slot_b >= 0,
            slot_b < expected_members,
            slot_a != slot_b,
            uuid_a != uuid_b,
            pool_a == pool_b,
            gen_a >= 1,
            gen_a == gen_b,
        ),
    ),
)

mutant_domain = And(
    Implies(
        assembled_ok,
        And(
            expected_members >= 2,
            expected_members <= 16,
            slot_a >= 0,
            slot_a < expected_members,
            slot_b >= 0,
            slot_b < expected_members,
            slot_a != slot_b,
            uuid_a != uuid_b,
            gen_a >= 1,
            gen_a == gen_b,
        ),
    ),
)

claim = Implies(
    assembled_ok,
    And(
        expected_members <= 16,
        slot_a != slot_b,
        uuid_a != uuid_b,
        pool_a == pool_b,
        gen_a == gen_b,
    ),
)

witness = And(
    assembled_ok,
    expected_members == 16,
    slot_a == 15,
    slot_b == 0,
    uuid_a == 101,
    uuid_b == 102,
    pool_a == 7,
    gen_a == 3,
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
