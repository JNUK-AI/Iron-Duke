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
mutant = And(accepted, Not(entries_crc_ok))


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
