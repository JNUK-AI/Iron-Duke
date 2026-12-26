"""Verify GPT partition matching requires valid header CRC32, array CRC32, and bounds."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

header_crc_ok = Bool("header_crc_ok")
entries_crc_ok = Bool("entries_crc_ok")
type_guid_match = Bool("type_guid_match")
first_usable = Int("first_usable")
last_usable = Int("last_usable")
first_lba = Int("first_lba")
last_lba = Int("last_lba")
accepted = Bool("accepted")

domain = Implies(
    accepted,
    And(
        header_crc_ok,
        entries_crc_ok,
        type_guid_match,
        first_usable >= 34,
        first_lba >= first_usable,
        first_lba <= last_lba,
        last_lba <= last_usable,
    ),
)

mutant_domain = Implies(
    accepted,
    And(
        header_crc_ok,
        type_guid_match,
        first_usable >= 34,
        first_lba >= first_usable,
        first_lba <= last_lba,
        last_lba <= last_usable,
    ),
)

claim = Implies(
    accepted,
    And(
        header_crc_ok,
        entries_crc_ok,
        type_guid_match,
        first_lba >= first_usable,
        last_lba <= last_usable,
    ),
)

witness = And(
    accepted,
    header_crc_ok,
    entries_crc_ok,
    type_guid_match,
    first_usable == 34,
    last_usable == 4096,
    first_lba == 2048,
    last_lba == 4095,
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
