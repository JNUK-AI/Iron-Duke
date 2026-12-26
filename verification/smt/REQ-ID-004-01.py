"""Verify fixed 416 B POSIX inode wire layout, mode mask, and nanosecond bounds."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

HEADER_BYTES = 128
INLINE_BYTES = 256
DIGEST_BYTES = 32
WIRE_BYTES = 416
MODE_MASK = 0x0FFF
MAX_NS = 999999999

mode = Int("mode")
ns = Int("ns")
inline_len = Int("inline_len")
valid_inode = Bool("valid_inode")

domain = Implies(
    valid_inode,
    And(
        mode >= 0,
        mode <= MODE_MASK,
        ns >= 0,
        ns <= MAX_NS,
        inline_len >= 0,
        inline_len <= INLINE_BYTES,
    ),
)

mutant_domain = Implies(
    valid_inode,
    And(
        mode >= 0,
        mode <= MODE_MASK,
        ns >= 0,
        inline_len >= 0,
        inline_len <= INLINE_BYTES,
    ),
)

claim = Implies(
    valid_inode,
    And(
        HEADER_BYTES + INLINE_BYTES + DIGEST_BYTES == WIRE_BYTES,
        mode <= MODE_MASK,
        ns <= MAX_NS,
        HEADER_BYTES + inline_len <= HEADER_BYTES + INLINE_BYTES,
    ),
)

witness = And(valid_inode, mode == 0o0644, ns == 999999999, inline_len == 256)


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
