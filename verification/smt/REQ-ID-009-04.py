"""Verify monotonic LockRank ordering and CheckpointFlush exclusion across 4 SMP workers."""

from z3 import And, Bool, If, Implies, Int, Not, Or, Solver, sat, unsat

# LockRank encoding: None=0, ReadShared=1, CommitExclusive=2, CheckpointFlush=3.
# DispatchStatus encoding: Ok=0, InvalidArgs=1, LockOrderViolation=2, Busy=3, NotMounted=4.
RANK_NONE = 0
RANK_READ_SHARED = 1
RANK_COMMIT_EXCLUSIVE = 2
RANK_CHECKPOINT_FLUSH = 3

STATUS_OK = 0
STATUS_INVALID_ARGS = 1
STATUS_LOCK_ORDER_VIOLATION = 2
STATUS_BUSY = 3
STATUS_NOT_MOUNTED = 4

held_rank = Int("held_rank")
req_rank = Int("req_rank")
active_readers = Int("active_readers")
commit_held = Bool("commit_held")
flush_held = Bool("flush_held")
mounted = Bool("mounted")
self_holds_read = Bool("self_holds_read")
self_holds_commit = Bool("self_holds_commit")
status = Int("status")

other_readers = active_readers - If(self_holds_read, 1, 0)

is_busy = Or(
    And(req_rank == RANK_READ_SHARED, Or(commit_held, flush_held)),
    And(req_rank == RANK_COMMIT_EXCLUSIVE, Or(commit_held, flush_held, other_readers > 0)),
    And(req_rank == RANK_CHECKPOINT_FLUSH, Or(flush_held, And(commit_held, Not(self_holds_commit)), other_readers > 0)),
)

domain = And(
    held_rank >= RANK_NONE,
    held_rank <= RANK_CHECKPOINT_FLUSH,
    req_rank >= RANK_READ_SHARED,
    req_rank <= RANK_CHECKPOINT_FLUSH,
    active_readers >= 0,
    active_readers <= 4,
    Implies(self_holds_read, active_readers >= 1),
    Implies(self_holds_commit, commit_held),
    Implies(Not(mounted), status == STATUS_NOT_MOUNTED),
    Implies(
        mounted,
        And(
            Implies(req_rank <= held_rank, status == STATUS_LOCK_ORDER_VIOLATION),
            Implies(And(req_rank > held_rank, is_busy), status == STATUS_BUSY),
            Implies(And(req_rank > held_rank, Not(is_busy)), status == STATUS_OK),
        ),
    ),
    Or(
        status == STATUS_OK,
        status == STATUS_INVALID_ARGS,
        status == STATUS_LOCK_ORDER_VIOLATION,
        status == STATUS_BUSY,
        status == STATUS_NOT_MOUNTED,
    ),
)

mutant_domain = And(
    held_rank >= RANK_NONE,
    held_rank <= RANK_CHECKPOINT_FLUSH,
    req_rank >= RANK_READ_SHARED,
    req_rank <= RANK_CHECKPOINT_FLUSH,
    active_readers >= 0,
    active_readers <= 4,
    mounted,
    status == STATUS_OK,
)

claim = And(
    Implies(status == STATUS_OK, req_rank > held_rank),
    Implies(And(status == STATUS_OK, req_rank == RANK_READ_SHARED), Not(Or(commit_held, flush_held))),
    Implies(And(status == STATUS_OK, req_rank == RANK_CHECKPOINT_FLUSH), And(other_readers == 0, Implies(Not(self_holds_commit), Not(commit_held)))),
    Implies(And(status == STATUS_OK, req_rank == RANK_COMMIT_EXCLUSIVE), other_readers == 0),
)

witness = And(
    mounted,
    held_rank == RANK_COMMIT_EXCLUSIVE,
    req_rank == RANK_CHECKPOINT_FLUSH,
    active_readers == 0,
    commit_held,
    self_holds_commit,
    Not(self_holds_read),
    Not(flush_held),
    status == STATUS_OK,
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
