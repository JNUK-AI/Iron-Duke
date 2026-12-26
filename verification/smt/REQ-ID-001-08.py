"""Verify checked 64-bit unsigned arithmetic range, ceil-div, and span bounds."""

from z3 import And, Bool, If, Implies, Int, Not, Solver, sat, unsat

U64_MAX = (1 << 64) - 1
BLK_SZ = 4096

a = Int("a")
b = Int("b")
add_ok = Bool("add_ok")
add_out = Int("add_out")
mul_ok = Bool("mul_ok")
mul_out = Int("mul_out")
off = Int("off")
length = Int("length")
bound = Int("bound")
range_ok = Bool("range_ok")
ceil_ok = Bool("ceil_ok")
ceil_out = Int("ceil_out")
first = Int("first")
last = Int("last")
span_ok = Bool("span_ok")
span_out = Int("span_out")

domain = And(
    a >= 0,
    a <= U64_MAX,
    b >= 0,
    b <= U64_MAX,
    off >= 0,
    off <= U64_MAX,
    length >= 0,
    length <= U64_MAX,
    bound >= 0,
    bound <= U64_MAX,
    first >= 0,
    first <= U64_MAX,
    last >= 0,
    last <= U64_MAX,
    add_ok == (b <= U64_MAX - a),
    add_out == If(add_ok, a + b, 0),
    mul_ok == If(a == 0, True, b <= U64_MAX / a),
    mul_out == If(mul_ok, a * b, 0),
    range_ok == And(off <= bound, length <= bound - off),
    ceil_ok == True,  # noqa: E712
    ceil_out == (a / BLK_SZ) + If(a % BLK_SZ != 0, 1, 0),
    span_ok == And(first <= last, (last - first) < U64_MAX),
    span_out == If(span_ok, (last - first) + 1, 0),
)

mutant_domain = And(
    a >= 0,
    a <= U64_MAX,
    b >= 0,
    b <= U64_MAX,
    off >= 0,
    off <= U64_MAX,
    length >= 0,
    length <= U64_MAX,
    bound >= 0,
    bound <= U64_MAX,
    first >= 0,
    first <= U64_MAX,
    last >= 0,
    last <= U64_MAX,
    add_ok == True,  # noqa: E712
    add_out == (a + b) % (U64_MAX + 1),
    mul_ok == True,  # noqa: E712
    mul_out == (a * b) % (U64_MAX + 1),
    range_ok == And(off <= bound, length <= bound - off),
    ceil_ok == True,  # noqa: E712
    ceil_out == (a / BLK_SZ) + If(a % BLK_SZ != 0, 1, 0),
    span_ok == (first <= last),
    span_out == If(span_ok, ((last - first) + 1) % (U64_MAX + 1), 0),
)

claim = And(
    Implies(add_ok, And(add_out == a + b, add_out <= U64_MAX)),
    Implies(mul_ok, And(mul_out == a * b, mul_out <= U64_MAX)),
    Implies(range_ok, off + length <= bound),
    And(ceil_out * BLK_SZ >= a, (ceil_out - 1) * BLK_SZ < a),
    Implies(span_ok, And(span_out >= 1, span_out == last - first + 1, span_out <= U64_MAX)),
)

witness = And(
    a == 4097,
    b == 4096,
    add_ok,
    mul_ok,
    off == 1024,
    length == 4096,
    bound == 8192,
    range_ok,
    first == 0,
    last == 4095,
    span_ok,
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
