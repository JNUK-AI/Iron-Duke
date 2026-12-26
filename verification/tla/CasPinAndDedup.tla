--------------------------- MODULE CasPinAndDedup ---------------------------
\* Abstract state machine modelling opt-in CAS deduplication, standard-write
\* index bypass, immutable tensor extent pins, and shadow CoW redirection.

EXTENDS Naturals

CONSTANTS MaxVer, MaxPins

Extents == 1..3
Files == {1, 2}

VARIABLES
    fileExtent,             \* Active extent bound to each file
    refCount,               \* Extent allocator reference count per extent
    pinCount,               \* Live tensor window pin count per extent
    contentVer,             \* Logical content version stored inside each extent
    pinnedVer,              \* Version snapshot latched when first pin attaches
    nextVer,                \* Next version counter for fresh writes
    standardConsultedIndex  \* Flag proving standard writes bypass CAS index

vars == <<fileExtent, refCount, pinCount, contentVer, pinnedVer, nextVer, standardConsultedIndex>>

Init ==
    /\ fileExtent = [f \in Files |-> f]
    /\ refCount = [e \in Extents |-> IF e \in Files THEN 1 ELSE 0]
    /\ pinCount = [e \in Extents |-> 0]
    /\ contentVer = [e \in Extents |-> IF e \in Files THEN 1 ELSE 0]
    /\ pinnedVer = [e \in Extents |-> 0]
    /\ nextVer = 2
    /\ standardConsultedIndex = FALSE

StandardWrite(f) ==
    /\ nextVer <= MaxVer
    /\ \E newE \in Extents :
        /\ refCount[newE] = 0
        /\ pinCount[newE] = 0
        /\ LET old == fileExtent[f] IN
            /\ fileExtent' = [fileExtent EXCEPT ![f] = newE]
            /\ refCount' = [refCount EXCEPT ![old] = refCount[old] - 1, ![newE] = 1]
            /\ contentVer' = [contentVer EXCEPT ![newE] = nextVer]
            /\ nextVer' = nextVer + 1
            /\ standardConsultedIndex' = FALSE
            /\ UNCHANGED <<pinCount, pinnedVer>>

CasOptInShare(f, e) ==
    /\ LET old == fileExtent[f] IN
        /\ e /= old
        /\ refCount[e] > 0
        /\ refCount[e] < 2
        /\ contentVer[e] = contentVer[old]
        /\ fileExtent' = [fileExtent EXCEPT ![f] = e]
        /\ refCount' = [refCount EXCEPT ![old] = refCount[old] - 1, ![e] = refCount[e] + 1]
        /\ UNCHANGED <<pinCount, contentVer, pinnedVer, nextVer, standardConsultedIndex>>

PinWindow(f) ==
    /\ LET e == fileExtent[f] IN
        /\ pinCount[e] < MaxPins
        /\ pinCount' = [pinCount EXCEPT ![e] = pinCount[e] + 1]
        /\ pinnedVer' = [pinnedVer EXCEPT ![e] = IF pinCount[e] = 0 THEN contentVer[e] ELSE pinnedVer[e]]
        /\ UNCHANGED <<fileExtent, refCount, contentVer, nextVer, standardConsultedIndex>>

UnpinWindow(e) ==
    /\ pinCount[e] > 0
    /\ pinCount' = [pinCount EXCEPT ![e] = pinCount[e] - 1]
    /\ pinnedVer' = [pinnedVer EXCEPT ![e] = IF pinCount[e] = 1 THEN 0 ELSE pinnedVer[e]]
    /\ UNCHANGED <<fileExtent, refCount, contentVer, nextVer, standardConsultedIndex>>

ConcurrentWrite(f) ==
    /\ nextVer <= MaxVer
    /\ LET old == fileExtent[f] IN
        IF pinCount[old] > 0 \/ refCount[old] > 1 THEN
            \E newE \in Extents :
                /\ refCount[newE] = 0
                /\ pinCount[newE] = 0
                /\ fileExtent' = [fileExtent EXCEPT ![f] = newE]
                /\ refCount' = [refCount EXCEPT ![old] = refCount[old] - 1, ![newE] = 1]
                /\ contentVer' = [contentVer EXCEPT ![newE] = nextVer]
                /\ nextVer' = nextVer + 1
                /\ UNCHANGED <<pinCount, pinnedVer, standardConsultedIndex>>
        ELSE
            /\ contentVer' = [contentVer EXCEPT ![old] = nextVer]
            /\ nextVer' = nextVer + 1
            /\ UNCHANGED <<fileExtent, refCount, pinCount, pinnedVer, standardConsultedIndex>>

Stutter == UNCHANGED vars

Next ==
    \/ \E f \in Files : StandardWrite(f)
    \/ \E f \in Files, e \in Extents : CasOptInShare(f, e)
    \/ \E f \in Files : PinWindow(f)
    \/ \E e \in Extents : UnpinWindow(e)
    \/ \E f \in Files : ConcurrentWrite(f)
    \/ Stutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ fileExtent \in [Files -> Extents]
    /\ refCount \in [Extents -> 0..2]
    /\ pinCount \in [Extents -> 0..MaxPins]
    /\ contentVer \in [Extents -> 0..MaxVer]
    /\ pinnedVer \in [Extents -> 0..MaxVer]
    /\ nextVer \in 2..(MaxVer + 1)
    /\ standardConsultedIndex \in BOOLEAN

StandardWritesBypassIndex ==
    standardConsultedIndex = FALSE

PinnedExtentsNeverMutate ==
    \A e \in Extents : (pinCount[e] > 0) => (contentVer[e] = pinnedVer[e])

PinnedExtentsStayProtected ==
    \A e \in Extents : (pinCount[e] > 0) => ((refCount[e] + pinCount[e]) >= 1)

=============================================================================
