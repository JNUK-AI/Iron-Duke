"""Verify badge verification precedes subtree checks and ancestor walks fail closed."""

from z3 import And, Bool, Implies, Not, Solver, sat, unsat

badge_ok = Bool("badge_ok")
subvol_match = Bool("subvol_match")
endpoints_valid = Bool("endpoints_valid")
walk_exhausted = Bool("walk_exhausted")
ancestor_reached = Bool("ancestor_reached")
subtree_allowed = Bool("subtree_allowed")
confinement_invoked = Bool("confinement_invoked")
granted = Bool("granted")

domain = And(
    confinement_invoked == And(badge_ok, subvol_match),
    subtree_allowed == And(endpoints_valid, Not(walk_exhausted), ancestor_reached),
    granted == And(badge_ok, subvol_match, subtree_allowed),
)

mutant_domain = And(
    confinement_invoked,
    subtree_allowed == And(endpoints_valid, ancestor_reached),
    granted == And(badge_ok, subvol_match, subtree_allowed),
)

claim = And(
    Implies(Not(badge_ok), Not(confinement_invoked)),
    Implies(walk_exhausted, Not(subtree_allowed)),
    Implies(Not(endpoints_valid), Not(subtree_allowed)),
    Implies(granted, And(badge_ok, subvol_match, endpoints_valid, Not(walk_exhausted))),
)

witness = And(
    badge_ok,
    subvol_match,
    endpoints_valid,
    Not(walk_exhausted),
    ancestor_reached,
    confinement_invoked,
    subtree_allowed,
    granted,
)


def main() -> None:
    """Execute soundness, witness, and relaxed mutant checks under Z3."""
    s = Solver()
    s.add(domain, Not(claim))
    assert s.check() == unsat, "Subtree confinement order claim failed."

    w = Solver()
    w.add(domain, witness)
    assert w.check() == sat, "Subtree confinement witness unsatisfied."

    m = Solver()
    m.add(mutant_domain, Not(claim))
    assert m.check() == sat, "Relaxed mutant failed to violate confinement claim."
    print("REQ-ID-005-07: unsat/sat/mutant-sat verified")


if __name__ == "__main__":
    main()
