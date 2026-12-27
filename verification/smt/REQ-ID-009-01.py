"""Verify IronDukeOp wire opcodes remain strictly inside 0x701..0x7FF."""

from z3 import And, Bool, Implies, Int, Not, Or, Solver, sat, unsat

# IronDukeOp enum coverage:
IRONDUKE_OPS = (
    "MountVolume",
    "OpenNode",
    "ReadBytes",
    "WriteBytes",
    "CloseNode",
    "StatNode",
    "MutateNamespace",
    "CreateSubvolume",
    "CaptureSnapshot",
    "RollbackSubvolume",
    "ReflinkClone",
    "MapTensorWindow",
    "AppendProvenance",
    "QueryVectorTopK",
    "ScrubBatch",
    "Shutdown",
)

OP_MIN = 0x701
OP_MAX = 0x7FF
OP_DATA_MAX = 0x70F
OP_SHUTDOWN = 0x7FF

opcode = Int("opcode")
valid = Bool("valid")

domain = And(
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
