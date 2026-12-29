"""Verify order-independent VDEV pool assembly binds unique canonical slots."""

from z3 import And, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat

# TopologyStatus enum domain values bound to solver constraints.
TOPOLOGY_OK = 0
TOPOLOGY_INVALID_INPUT = 1
TOPOLOGY_CORRUPT_LABEL = 2
TOPOLOGY_POOL_UUID_MISMATCH = 3
TOPOLOGY_DUPLICATE_MEMBER_UUID = 4
TOPOLOGY_DUPLICATE_OR_STALE_SLOT = 5
TOPOLOGY_POLICY_MISMATCH = 6

expected_members = Int("expected_members")
slot_a = Int("slot_a")
slot_b = Int("slot_b")
slot_stale = Int("slot_stale")
uuid_a = Int("uuid_a")
uuid_b = Int("uuid_b")
pool_a = Int("pool_a")
pool_b = Int("pool_b")
gen_a = Int("gen_a")
gen_b = Int("gen_b")
gen_stale = Int("gen_stale")
max_gen = If(gen_a >= gen_b, If(gen_a >= gen_stale, gen_a, gen_stale), If(gen_b >= gen_stale, gen_b, gen_stale))
active_a = gen_a == max_gen
active_b = gen_b == max_gen
status = Int("status")
assembled_ok = Bool("assembled_ok")

domain = And(
    Or(
        status == TOPOLOGY_OK,
        status == TOPOLOGY_INVALID_INPUT,
        status == TOPOLOGY_CORRUPT_LABEL,
        status == TOPOLOGY_POOL_UUID_MISMATCH,
        status == TOPOLOGY_DUPLICATE_MEMBER_UUID,
        status == TOPOLOGY_DUPLICATE_OR_STALE_SLOT,
        status == TOPOLOGY_POLICY_MISMATCH,
    ),
    assembled_ok == (status == TOPOLOGY_OK),
    Implies(
        assembled_ok,
        And(
            expected_members >= 2,
            expected_members <= 16,
            slot_a >= 0,
            slot_a < expected_members,
            slot_b >= 0,
            slot_b < expected_members,
            slot_stale >= 0,
            slot_stale < expected_members,
            pool_a == pool_b,
            gen_a >= 1,
            gen_b >= 1,
            gen_stale >= 1,
            Implies(And(active_a, active_b), And(slot_a != slot_b, uuid_a != uuid_b)),
        ),
    ),
)

mutant_domain = And(
    assembled_ok == (status == TOPOLOGY_OK),
    Implies(
        assembled_ok,
        And(
            expected_members >= 2,
            expected_members <= 16,
            slot_a >= 0,
            slot_a < expected_members,
            slot_b >= 0,
            slot_b < expected_members,
            gen_a >= 1,
            gen_b >= 1,
            gen_stale >= 1,
        ),
    ),
)

claim = Implies(
    assembled_ok,
    And(
        expected_members <= 16,
        pool_a == pool_b,
        Implies(And(active_a, active_b), And(slot_a != slot_b, uuid_a != uuid_b)),
    ),
)

witness = And(
    assembled_ok,
    expected_members == 3,
    slot_a == 0,
    slot_b == 1,
    slot_stale == 1,
    uuid_a == 101,
    uuid_b == 102,
    pool_a == 7,
    gen_a == 2,
    gen_b == 2,
    gen_stale == 1,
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
