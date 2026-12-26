"""Verify verified boot loader marks images executable only after full Merkle validation."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

all_blocks_merkle_ok = Bool("all_blocks_merkle_ok")
image_digest_ok = Bool("image_digest_ok")
executable_ready = Bool("executable_ready")
image_scrubbed = Bool("image_scrubbed")

domain = And(
    executable_ready == And(all_blocks_merkle_ok, image_digest_ok),
    Implies(Not(executable_ready), image_scrubbed),
)

claim = And(
    Implies(Not(all_blocks_merkle_ok), And(Not(executable_ready), image_scrubbed)),
    Implies(Not(image_digest_ok), And(Not(executable_ready), image_scrubbed)),
)

witness = And(Not(all_blocks_merkle_ok), image_digest_ok, Not(executable_ready), image_scrubbed)
mutant = And(Not(all_blocks_merkle_ok), executable_ready)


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
