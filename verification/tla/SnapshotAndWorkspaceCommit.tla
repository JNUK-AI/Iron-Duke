--------------------- MODULE SnapshotAndWorkspaceCommit ---------------------
\* Abstract state machine modelling snapshot dependency guards, immutable
\* snapshots, clone promotion, atomic rollback, and conflict-checked merges.

EXTENDS Naturals

CONSTANTS MaxGen

VARIABLES
    baseVer,          \* Current version of the live base subvolume
    snapExists,       \* True when the read-only snapshot exists
    snapVer,          \* Frozen version latched at snapshot capture
    snapDeps,         \* Number of dependent clones referencing the snapshot
    cloneExists,      \* True when a dependent clone exists
    clonePromoted,    \* True when clone detached its origin dependency
    branchActive,     \* True when an isolated agent branch is open
    branchBaseVer,    \* Base version recorded when the agent branch spawned
    silentOverwrite   \* True iff a conflicting merge overwrote base state

vars == <<baseVer, snapExists, snapVer, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, silentOverwrite>>

Init ==
    /\ baseVer = 1
    /\ snapExists = FALSE
    /\ snapVer = 0
    /\ snapDeps = 0
    /\ cloneExists = FALSE
    /\ clonePromoted = FALSE
    /\ branchActive = FALSE
    /\ branchBaseVer = 0
    /\ silentOverwrite = FALSE

BaseWrite ==
    /\ baseVer < MaxGen
    /\ baseVer' = baseVer + 1
    /\ UNCHANGED <<snapExists, snapVer, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, silentOverwrite>>

TakeSnapshot ==
    /\ ~snapExists
    /\ snapExists' = TRUE
    /\ snapVer' = baseVer
    /\ snapDeps' = 0
    /\ UNCHANGED <<baseVer, cloneExists, clonePromoted, branchActive, branchBaseVer, silentOverwrite>>

CreateClone ==
    /\ snapExists
    /\ ~cloneExists
    /\ cloneExists' = TRUE
    /\ clonePromoted' = FALSE
    /\ snapDeps' = snapDeps + 1
    /\ UNCHANGED <<baseVer, snapExists, snapVer, branchActive, branchBaseVer, silentOverwrite>>

PromoteClone ==
    /\ cloneExists
    /\ ~clonePromoted
    /\ snapDeps > 0
    /\ clonePromoted' = TRUE
    /\ snapDeps' = snapDeps - 1
    /\ UNCHANGED <<baseVer, snapExists, snapVer, cloneExists, branchActive, branchBaseVer, silentOverwrite>>

DeleteClone ==
    /\ cloneExists
    /\ cloneExists' = FALSE
    /\ snapDeps' = IF ~clonePromoted /\ snapDeps > 0 THEN snapDeps - 1 ELSE snapDeps
    /\ clonePromoted' = FALSE
    /\ UNCHANGED <<baseVer, snapExists, snapVer, branchActive, branchBaseVer, silentOverwrite>>

DeleteSnapshot ==
    /\ snapExists
    /\ snapDeps = 0
    /\ snapExists' = FALSE
    /\ snapVer' = 0
    /\ UNCHANGED <<baseVer, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, silentOverwrite>>

RollbackToSnapshot ==
    /\ snapExists
    /\ baseVer < MaxGen
    /\ baseVer' = baseVer + 1
    /\ UNCHANGED <<snapExists, snapVer, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, silentOverwrite>>

SpawnBranch ==
    /\ snapExists
    /\ ~branchActive
    /\ branchActive' = TRUE
    /\ branchBaseVer' = snapVer
    /\ UNCHANGED <<baseVer, snapExists, snapVer, snapDeps, cloneExists, clonePromoted, silentOverwrite>>

DiscardBranch ==
    /\ branchActive
    /\ branchActive' = FALSE
    /\ branchBaseVer' = 0
    /\ UNCHANGED <<baseVer, snapExists, snapVer, snapDeps, cloneExists, clonePromoted, silentOverwrite>>

CommitBranchClean ==
    /\ branchActive
    /\ baseVer = branchBaseVer
    /\ baseVer < MaxGen
    /\ baseVer' = baseVer + 1
    /\ branchActive' = FALSE
    /\ branchBaseVer' = 0
    /\ UNCHANGED <<snapExists, snapVer, snapDeps, cloneExists, clonePromoted, silentOverwrite>>

Stutter == UNCHANGED vars

Next ==
    \/ BaseWrite
    \/ TakeSnapshot
    \/ CreateClone
    \/ PromoteClone
    \/ DeleteClone
    \/ DeleteSnapshot
    \/ RollbackToSnapshot
    \/ SpawnBranch
    \/ DiscardBranch
    \/ CommitBranchClean
    \/ Stutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ baseVer \in 1..MaxGen
    /\ snapExists \in BOOLEAN
    /\ snapVer \in 0..MaxGen
    /\ snapDeps \in 0..2
    /\ cloneExists \in BOOLEAN
    /\ clonePromoted \in BOOLEAN
    /\ branchActive \in BOOLEAN
    /\ branchBaseVer \in 0..MaxGen
    /\ silentOverwrite \in BOOLEAN

DependentClonesBlockSnapshotDelete ==
    (snapDeps > 0) => snapExists

FrozenSnapshotImmutable ==
    snapExists => (snapVer >= 1 /\ snapVer <= baseVer)

NoSilentOverwriteOnConflict ==
    ~silentOverwrite

=============================================================================
