"""Verify agent branch edit staging binds caller badges to stored branch keys."""

from z3 import And, Bool, Implies, Int, Not, Solver, sat, unsat

caller_key = Int("caller_key")
stored_key = Int("stored_key")
badge_valid = Bool("badge_valid")
rights_subset = Bool("rights_subset")
key_match = Bool("key_match")
staged = Bool("staged")

domain = And(
    caller_key >= 0,
    stored_key >= 0,
    key_match == (caller_key == stored_key),
    staged == And(key_match, badge_valid, rights_subset),
)

mutant_domain = And(
    caller_key >= 0,
    stored_key >= 0,
    key_match == (caller_key == stored_key),
    staged == And(badge_valid, rights_subset),
)

claim = Implies(staged, And(caller_key == stored_key, badge_valid, rights_subset))

witness = And(
    caller_key == 42,
    stored_key == 42,
    key_match,
    badge_valid,
    rights_subset,
    staged,
)


def main() -> None:
    """Execute soundness, witness, and relaxed mutant checks under Z3."""
    s = Solver()
    s.add(domain, Not(claim))
    assert s.check() == unsat, "Branch edit key binding claim failed."

    w = Solver()
    w.add(domain, witness)
    assert w.check() == sat, "Branch edit key binding witness unsatisfied."

    m = Solver()
    m.add(mutant_domain, Not(claim))
    assert m.check() == sat, "Relaxed mutant failed to violate key binding claim."
    print("REQ-ID-007-08: unsat/sat/mutant-sat verified")


if __name__ == "__main__":
    main()
