-------------------------- MODULE CowQuarantineBatch --------------------------
\* Abstract state machine modelling reference-counted extents, checkpoint
\* generation quarantine, and zero-leak transaction batch rollback.

EXTENDS FiniteSets, Naturals

CONSTANTS Blocks

VARIABLES
    committedGen,    \* Latest committed checkpoint generation
    batchState,      \* "idle", "active", "committed", or "aborted"
    committedSet,    \* Blocks referenced by committed superblock generation
    stagedSet,       \* Shadow blocks allocated by active batch
    quarantinedSet,  \* Retired blocks held until checkpoint generation commits
    freeSet,         \* Immediately allocatable free blocks
    retireGen        \* Function mapping quarantined block to retirement gen

vars == <<committedGen, batchState, committedSet, stagedSet, quarantinedSet, freeSet, retireGen>>

Init ==
    /\ committedGen = 1
    /\ batchState = "idle"
    /\ committedSet = {1}
    /\ stagedSet = {}
    /\ quarantinedSet = {}
    /\ freeSet = Blocks \ {1}
    /\ retireGen = [b \in Blocks |-> 0]

BeginBatch ==
    /\ batchState \in {"idle", "committed", "aborted"}
    /\ committedGen < 3
    /\ batchState' = "active"
    /\ stagedSet' = {}
    /\ UNCHANGED <<committedGen, committedSet, quarantinedSet, freeSet, retireGen>>

StageAlloc(b) ==
    /\ batchState = "active"
    /\ b \in freeSet
    /\ freeSet' = freeSet \ {b}
    /\ stagedSet' = stagedSet \cup {b}
    /\ UNCHANGED <<committedGen, batchState, committedSet, quarantinedSet, retireGen>>

AbortBatch ==
    /\ batchState = "active"
    /\ freeSet' = freeSet \cup stagedSet
    /\ stagedSet' = {}
    /\ batchState' = "aborted"
    /\ UNCHANGED <<committedGen, committedSet, quarantinedSet, retireGen>>

CommitBatch ==
    /\ batchState = "active"
    /\ stagedSet /= {}
    /\ LET nextGen == committedGen + 1
           retired == committedSet
       IN /\ committedGen' = nextGen
          /\ committedSet' = stagedSet
          /\ stagedSet' = {}
          /\ quarantinedSet' = quarantinedSet \cup retired
          /\ retireGen' = [b \in Blocks |-> IF b \in retired THEN nextGen ELSE retireGen[b]]
          /\ batchState' = "committed"
    /\ UNCHANGED freeSet

DrainQuarantine ==
    /\ batchState /= "active"
    /\ LET ready == {b \in quarantinedSet : retireGen[b] <= committedGen}
       IN /\ ready /= {}
          /\ quarantinedSet' = quarantinedSet \ ready
          /\ freeSet' = freeSet \cup ready
          /\ retireGen' = [b \in Blocks |-> IF b \in ready THEN 0 ELSE retireGen[b]]
    /\ UNCHANGED <<committedGen, batchState, committedSet, stagedSet>>

DoneStutter ==
    /\ batchState /= "active"
    /\ committedGen = 3
    /\ quarantinedSet = {}
    /\ UNCHANGED vars

Next ==
    \/ BeginBatch
    \/ \E b \in Blocks : StageAlloc(b)
    \/ AbortBatch
    \/ CommitBatch
    \/ DrainQuarantine
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ committedGen \in 1..3
    /\ batchState \in {"idle", "active", "committed", "aborted"}
    /\ committedSet \subseteq Blocks
    /\ stagedSet \subseteq Blocks
    /\ quarantinedSet \subseteq Blocks
    /\ freeSet \subseteq Blocks
    /\ retireGen \in [Blocks -> 0..3]

CommittedBlocksProtected ==
    (committedSet \cap freeSet = {}) /\ (committedSet \cap stagedSet = {}) /\ (committedSet \cap quarantinedSet = {})

QuarantinedExcludedFromFree ==
    (quarantinedSet \cap freeSet = {}) /\ (quarantinedSet \cap stagedSet = {})

ZeroLeaksAcrossAbortAndCommit ==
    (committedSet \cup stagedSet \cup quarantinedSet \cup freeSet = Blocks)
    /\ (batchState \in {"idle", "committed", "aborted"} => stagedSet = {})

=============================================================================
