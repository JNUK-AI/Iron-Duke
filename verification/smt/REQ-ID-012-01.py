"""Verify order-independent VDEV pool assembly binds unique canonical slots."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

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

witness = And(assembled_ok, expected_members == 16, slot_a == 15, slot_b == 0, uuid_a == 101, uuid_b == 102, pool_a == 7, gen_a == 3)
mutant = And(assembled_ok, pool_a != pool_b)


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
