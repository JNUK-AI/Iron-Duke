"""Verify IronDukeOp wire opcodes remain strictly inside 0x701..0x7FF."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# IronDukeOp enum coverage:

OP_MIN = 0x701
OP_MAX = 0x7FF
OP_DATA_MAX = 0x70F
OP_SHUTDOWN = 0x7FF

opcode = Int("opcode")
valid = Bool("valid")

enum_op = Int("enum_op")
domain = And(
    Or(enum_op == 1793, enum_op == 1794, enum_op == 1795, enum_op == 1796, enum_op == 1797, enum_op == 1798, enum_op == 1799, enum_op == 1800, enum_op == 1801, enum_op == 1802, enum_op == 1803, enum_op == 1804, enum_op == 1805, enum_op == 1806, enum_op == 1807, enum_op == 2047),
    valid == Or(And(opcode >= OP_MIN, opcode <= OP_DATA_MAX), opcode == OP_SHUTDOWN),
)

mutant_domain = And(
    valid == (opcode >= 0),
)

claim = Implies(valid, And(opcode >= OP_MIN, opcode <= OP_MAX))

witness = And(opcode == 0x704, valid)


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
