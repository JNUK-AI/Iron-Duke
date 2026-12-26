----------------------- MODULE AuthorityAndReservation -----------------------
\* Abstract state machine modelling dual capability/DAC authority gating
\* and guaranteed space reservation shielding against peer writes.

EXTENDS Naturals

CONSTANTS PoolTotal, GuarSub1

VARIABLES
    badgeOk,      \* Result of capability badge authentication
    dacOk,        \* Result of POSIX discretionary permission check
    granted,      \* Final dual-gate authorisation decision
    usedSub1,     \* Blocks allocated to reserved subvolume 1
    usedSub2      \* Blocks allocated to unreserved peer subvolume 2

vars == <<badgeOk, dacOk, granted, usedSub1, usedSub2>>

FreePool == PoolTotal - usedSub1 - usedSub2
UnmetSub1 == IF GuarSub1 > usedSub1 THEN GuarSub1 - usedSub1 ELSE 0
Unreserved == FreePool - UnmetSub1

Init ==
    /\ badgeOk \in BOOLEAN
    /\ dacOk \in BOOLEAN
    /\ granted = (badgeOk /\ dacOk)
    /\ usedSub1 = 0
    /\ usedSub2 = 0

CheckRequest(b, d) ==
    /\ badgeOk' = b
    /\ dacOk' = d
    /\ granted' = (b /\ d)
    /\ UNCHANGED <<usedSub1, usedSub2>>

AllocSub1 ==
    /\ FreePool >= 1
    /\ usedSub1' = usedSub1 + 1
    /\ UNCHANGED <<badgeOk, dacOk, granted, usedSub2>>

AllocSub2 ==
    /\ Unreserved >= 1
    /\ usedSub2' = usedSub2 + 1
    /\ UNCHANGED <<badgeOk, dacOk, granted, usedSub1>>

ReleaseSub1 ==
    /\ usedSub1 > 0
    /\ usedSub1' = usedSub1 - 1
    /\ UNCHANGED <<badgeOk, dacOk, granted, usedSub2>>

ReleaseSub2 ==
    /\ usedSub2 > 0
    /\ usedSub2' = usedSub2 - 1
    /\ UNCHANGED <<badgeOk, dacOk, granted, usedSub1>>

Next ==
    \/ \E b, d \in BOOLEAN : CheckRequest(b, d)
    \/ AllocSub1
    \/ AllocSub2
    \/ ReleaseSub1
    \/ ReleaseSub2

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ badgeOk \in BOOLEAN
    /\ dacOk \in BOOLEAN
    /\ granted \in BOOLEAN
    /\ usedSub1 \in 0..PoolTotal
    /\ usedSub2 \in 0..PoolTotal

ZeroUnauthorisedGrants ==
    granted => (badgeOk /\ dacOk)

PoolBlockConservation ==
    usedSub1 + usedSub2 <= PoolTotal

ReservationShieldedFromPeers ==
    FreePool >= UnmetSub1

=============================================================================
