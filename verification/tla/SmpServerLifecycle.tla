------------------------ MODULE SmpServerLifecycle ------------------------
\* Models 4-worker SMP ReadShared, CommitExclusive, and CheckpointFlush exclusion
\* across DispatchStatus outcomes and supervised server restart.

EXTENDS Naturals

CONSTANTS Workers, MaxGen

VARIABLES
    readers,
    writer,
    flushing,
    mounted,
    gen,
    lastStatus,
    activeRank

LockRanks == {"None", "ReadShared", "CommitExclusive", "CheckpointFlush"}
DispatchStatuses == {"Ok", "InvalidArgs", "LockOrderViolation", "Busy", "NotMounted"}

vars == <<readers, writer, flushing, mounted, gen, lastStatus, activeRank>>

Init ==
    /\ readers = 0
    /\ writer = FALSE
    /\ flushing = FALSE
    /\ mounted = TRUE
    /\ gen = 1
    /\ lastStatus = "Ok"
    /\ activeRank = "None"

StartRead ==
    /\ mounted
    /\ ~writer
    /\ ~flushing
    /\ readers < Workers
    /\ readers' = readers + 1
    /\ lastStatus' = "Ok"
    /\ activeRank' = "ReadShared"
    /\ UNCHANGED <<writer, flushing, mounted, gen>>

FinishRead ==
    /\ readers > 0
    /\ readers' = readers - 1
    /\ lastStatus' = "Ok"
    /\ activeRank' = IF readers = 1 THEN "None" ELSE "ReadShared"
    /\ UNCHANGED <<writer, flushing, mounted, gen>>

StartCommit ==
    /\ mounted
    /\ ~writer
    /\ ~flushing
    /\ readers = 0
    /\ gen < MaxGen
    /\ writer' = TRUE
    /\ lastStatus' = "Ok"
    /\ activeRank' = "CommitExclusive"
    /\ UNCHANGED <<readers, flushing, mounted, gen>>

StartCheckpointFlush ==
    /\ mounted
    /\ writer
    /\ ~flushing
    /\ readers = 0
    /\ flushing' = TRUE
    /\ lastStatus' = "Ok"
    /\ activeRank' = "CheckpointFlush"
    /\ UNCHANGED <<readers, writer, mounted, gen>>

FinishCheckpointFlush ==
    /\ flushing
    /\ flushing' = FALSE
    /\ lastStatus' = "Ok"
    /\ activeRank' = "CommitExclusive"
    /\ UNCHANGED <<readers, writer, mounted, gen>>

FinishCommit ==
    /\ writer
    /\ ~flushing
    /\ writer' = FALSE
    /\ gen' = gen + 1
    /\ lastStatus' = "Ok"
    /\ activeRank' = "None"
    /\ UNCHANGED <<readers, flushing, mounted>>

RejectUnmounted ==
    /\ ~mounted
    /\ lastStatus' = "NotMounted"
    /\ UNCHANGED <<readers, writer, flushing, mounted, gen, activeRank>>

RejectBusy ==
    /\ mounted
    /\ (writer \/ flushing)
    /\ lastStatus' = "Busy"
    /\ UNCHANGED <<readers, writer, flushing, mounted, gen, activeRank>>

ShutdownOrCrash ==
    /\ mounted
    /\ ~writer
    /\ ~flushing
    /\ readers = 0
    /\ mounted' = FALSE
    /\ lastStatus' = "Ok"
    /\ activeRank' = "None"
    /\ UNCHANGED <<readers, writer, flushing, gen>>

RestartRecover ==
    /\ ~mounted
    /\ mounted' = TRUE
    /\ lastStatus' = "Ok"
    /\ activeRank' = "None"
    /\ UNCHANGED <<readers, writer, flushing, gen>>

Next ==
    \/ StartRead
    \/ FinishRead
    \/ StartCommit
    \/ StartCheckpointFlush
    \/ FinishCheckpointFlush
    \/ FinishCommit
    \/ RejectUnmounted
    \/ RejectBusy
    \/ ShutdownOrCrash
    \/ RestartRecover

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ readers \in 0..Workers
    /\ writer \in BOOLEAN
    /\ flushing \in BOOLEAN
    /\ mounted \in BOOLEAN
    /\ gen \in 1..MaxGen
    /\ lastStatus \in DispatchStatuses
    /\ activeRank \in LockRanks

ReadWriteExclusive ==
    (writer \/ flushing) => (readers = 0)

FlushRequiresCommit ==
    flushing => writer

GenerationPositive ==
    gen >= 1

=============================================================================
