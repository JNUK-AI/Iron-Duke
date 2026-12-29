--------------------- MODULE SnapshotAndWorkspaceCommit ---------------------
\* Abstract state machine modelling snapshot dependency guards, immutable
\* snapshots, clone promotion, atomic rollback, and conflict-checked merges.

EXTENDS Naturals

CONSTANTS MaxGen

VARIABLES
    baseVer,          \* Current version of the live base subvolume
    baseContent,      \* Logical content token stored at the live base root
    snapExists,       \* True when the read-only snapshot exists
    snapVer,          \* Frozen version latched at snapshot capture
    snapContent,      \* Logical content token latched at snapshot capture
    snapDeps,         \* Number of dependent clones and active branches pinning the snapshot
    cloneExists,      \* True when a dependent clone exists
    clonePromoted,    \* True when clone detached its origin dependency
    branchActive,     \* True when an isolated agent branch is open
    branchBaseVer,    \* Base version recorded when the agent branch spawned
    commitOutcome     \* Latest merge outcome token

vars == <<baseVer, baseContent, snapExists, snapVer, snapContent, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, commitOutcome>>

Init ==
    /\ baseVer = 1
    /\ baseContent = 1
    /\ snapExists = FALSE
    /\ snapVer = 0
    /\ snapContent = 0
    /\ snapDeps = 0
    /\ cloneExists = FALSE
    /\ clonePromoted = FALSE
    /\ branchActive = FALSE
    /\ branchBaseVer = 0
    /\ commitOutcome = "idle"

BaseWrite ==
    /\ baseVer < MaxGen
    /\ baseVer' = baseVer + 1
    /\ baseContent' = baseVer + 1
    /\ UNCHANGED <<snapExists, snapVer, snapContent, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, commitOutcome>>

TakeSnapshot ==
    /\ ~snapExists
    /\ snapExists' = TRUE
    /\ snapVer' = baseVer
    /\ snapContent' = baseContent
    /\ snapDeps' = 0
    /\ UNCHANGED <<baseVer, baseContent, cloneExists, clonePromoted, branchActive, branchBaseVer, commitOutcome>>

CreateClone ==
    /\ snapExists
    /\ ~cloneExists
    /\ snapDeps < 2
    /\ cloneExists' = TRUE
    /\ clonePromoted' = FALSE
    /\ snapDeps' = snapDeps + 1
    /\ UNCHANGED <<baseVer, baseContent, snapExists, snapVer, snapContent, branchActive, branchBaseVer, commitOutcome>>

PromoteClone ==
    /\ cloneExists
    /\ ~clonePromoted
    /\ snapDeps > 0
    /\ clonePromoted' = TRUE
    /\ snapDeps' = snapDeps - 1
    /\ UNCHANGED <<baseVer, baseContent, snapExists, snapVer, snapContent, cloneExists, branchActive, branchBaseVer, commitOutcome>>

DeleteClone ==
    /\ cloneExists
    /\ cloneExists' = FALSE
    /\ snapDeps' = IF ~clonePromoted /\ snapDeps > 0 THEN snapDeps - 1 ELSE snapDeps
    /\ clonePromoted' = FALSE
    /\ UNCHANGED <<baseVer, baseContent, snapExists, snapVer, snapContent, branchActive, branchBaseVer, commitOutcome>>

DeleteSnapshot ==
    /\ snapExists
    /\ snapDeps = 0
    /\ snapExists' = FALSE
    /\ snapVer' = 0
    /\ snapContent' = 0
    /\ UNCHANGED <<baseVer, baseContent, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer, commitOutcome>>

RollbackToSnapshot ==
    /\ snapExists
    /\ baseVer < MaxGen
    /\ baseVer' = baseVer + 1
    /\ baseContent' = snapContent
    /\ commitOutcome' = "idle"
    /\ UNCHANGED <<snapExists, snapVer, snapContent, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer>>

SpawnBranch ==
    /\ snapExists
    /\ ~branchActive
    /\ snapDeps < 2
    /\ branchActive' = TRUE
    /\ branchBaseVer' = snapVer
    /\ snapDeps' = snapDeps + 1
    /\ commitOutcome' = "idle"
    /\ UNCHANGED <<baseVer, baseContent, snapExists, snapVer, snapContent, cloneExists, clonePromoted>>

DiscardBranch ==
    /\ branchActive
    /\ snapDeps > 0
    /\ branchActive' = FALSE
    /\ branchBaseVer' = 0
    /\ snapDeps' = snapDeps - 1
    /\ commitOutcome' = "idle"
    /\ UNCHANGED <<baseVer, baseContent, snapExists, snapVer, snapContent, cloneExists, clonePromoted>>

CommitBranchClean ==
    /\ branchActive
    /\ snapDeps > 0
    /\ baseVer = branchBaseVer
    /\ baseVer < MaxGen
    /\ baseVer' = baseVer + 1
    /\ baseContent' = baseVer + 1
    /\ branchActive' = FALSE
    /\ branchBaseVer' = 0
    /\ snapDeps' = snapDeps - 1
    /\ commitOutcome' = "committed"
    /\ UNCHANGED <<snapExists, snapVer, snapContent, cloneExists, clonePromoted>>

AttemptConflictCommit ==
    /\ branchActive
    /\ baseVer /= branchBaseVer
    /\ commitOutcome' = "conflict_rejected"
    /\ UNCHANGED <<baseVer, baseContent, snapExists, snapVer, snapContent, snapDeps, cloneExists, clonePromoted, branchActive, branchBaseVer>>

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
    \/ AttemptConflictCommit
    \/ Stutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ baseVer \in 1..MaxGen
    /\ baseContent \in 1..MaxGen
    /\ snapExists \in BOOLEAN
    /\ snapVer \in 0..MaxGen
    /\ snapContent \in 0..MaxGen
    /\ snapDeps \in 0..2
    /\ cloneExists \in BOOLEAN
    /\ clonePromoted \in BOOLEAN
    /\ branchActive \in BOOLEAN
    /\ branchBaseVer \in 0..MaxGen
    /\ commitOutcome \in {"idle", "committed", "conflict_rejected"}

DependentClonesBlockSnapshotDelete ==
    (snapDeps > 0) => snapExists

FrozenSnapshotImmutable ==
    snapExists => (snapVer >= 1 /\ snapVer <= baseVer /\ snapContent >= 1)

NoSilentOverwriteOnConflict ==
    (commitOutcome = "conflict_rejected") => (branchActive /\ baseVer /= branchBaseVer)

=============================================================================
