-------------------------- MODULE StreamTransaction --------------------------
\* Abstract state machine modelling staged stream transactions,
\* CommitExclusive single-writer serialisation, and deferred quarantine drain.

EXTENDS FiniteSets, Naturals

CONSTANTS Writers, Blocks

VARIABLES
    owner,          \* "none" or active writer holding CommitExclusive
    phase,          \* "idle", "staged", "validated", "published", "aborted"
    committedGen,   \* Latest committed checkpoint generation
    liveSet,        \* Blocks referenced by committed file extent maps
    stagedSet,      \* Shadow blocks reserved by active transaction
    quarantinedSet, \* Retired blocks awaiting checkpoint commit
    freeSet,        \* Immediately allocatable free blocks
    retireGen       \* Retirement generation recorded per quarantined block

vars == <<owner, phase, committedGen, liveSet, stagedSet, quarantinedSet, freeSet, retireGen>>

Init ==
    /\ owner = "none"
    /\ phase = "idle"
    /\ committedGen = 1
    /\ liveSet = {1}
    /\ stagedSet = {}
    /\ quarantinedSet = {}
    /\ freeSet = Blocks \ {1}
    /\ retireGen = [b \in Blocks |-> 0]

BeginTx(w) ==
    /\ owner = "none"
    /\ phase \in {"idle", "published", "aborted"}
    /\ committedGen < 3
    /\ owner' = w
    /\ phase' = "staged"
    /\ stagedSet' = {}
    /\ UNCHANGED <<committedGen, liveSet, quarantinedSet, freeSet, retireGen>>

StageAlloc(b) ==
    /\ owner /= "none"
    /\ phase = "staged"
    /\ b \in freeSet
    /\ freeSet' = freeSet \ {b}
    /\ stagedSet' = stagedSet \cup {b}
    /\ UNCHANGED <<owner, phase, committedGen, liveSet, quarantinedSet, retireGen>>

ValidateOk ==
    /\ owner /= "none"
    /\ phase = "staged"
    /\ stagedSet /= {}
    /\ phase' = "validated"
    /\ UNCHANGED <<owner, committedGen, liveSet, stagedSet, quarantinedSet, freeSet, retireGen>>

AbortTx ==
    /\ owner /= "none"
    /\ phase \in {"staged", "validated"}
    /\ freeSet' = freeSet \cup stagedSet
    /\ stagedSet' = {}
    /\ owner' = "none"
    /\ phase' = "aborted"
    /\ UNCHANGED <<committedGen, liveSet, quarantinedSet, retireGen>>

PublishTx ==
    /\ owner /= "none"
    /\ phase = "validated"
    /\ LET nextGen == committedGen + 1
           retired == liveSet
       IN /\ committedGen' = nextGen
          /\ liveSet' = stagedSet
          /\ stagedSet' = {}
          /\ quarantinedSet' = quarantinedSet \cup retired
          /\ retireGen' = [b \in Blocks |-> IF b \in retired THEN nextGen ELSE retireGen[b]]
          /\ owner' = "none"
          /\ phase' = "published"
    /\ UNCHANGED freeSet

DrainQuarantine ==
    /\ owner = "none"
    /\ LET ready == {b \in quarantinedSet : retireGen[b] <= committedGen}
       IN /\ ready /= {}
          /\ quarantinedSet' = quarantinedSet \ ready
          /\ freeSet' = freeSet \cup ready
          /\ retireGen' = [b \in Blocks |-> IF b \in ready THEN 0 ELSE retireGen[b]]
    /\ UNCHANGED <<owner, phase, committedGen, liveSet, stagedSet>>

DoneStutter ==
    /\ owner = "none"
    /\ committedGen = 3
    /\ quarantinedSet = {}
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Writers : BeginTx(w)
    \/ \E b \in Blocks : StageAlloc(b)
    \/ ValidateOk
    \/ AbortTx
    \/ PublishTx
    \/ DrainQuarantine
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ owner \in Writers \cup {"none"}
    /\ phase \in {"idle", "staged", "validated", "published", "aborted"}
    /\ committedGen \in 1..3
    /\ liveSet \subseteq Blocks
    /\ stagedSet \subseteq Blocks
    /\ quarantinedSet \subseteq Blocks
    /\ freeSet \subseteq Blocks
    /\ retireGen \in [Blocks -> 0..3]

SingleWriterSerialisation ==
    (phase \in {"staged", "validated"}) => (owner \in Writers)

AtomicityOnAbort ==
    (phase \in {"idle", "published", "aborted"}) => (stagedSet = {} /\ owner = "none")

NoPrematureReclamation ==
    (liveSet \cap freeSet = {}) /\ (liveSet \cap quarantinedSet = {}) /\ (quarantinedSet \cap freeSet = {})

BlockConservation ==
    (liveSet \cup stagedSet \cup quarantinedSet \cup freeSet) = Blocks

=============================================================================
