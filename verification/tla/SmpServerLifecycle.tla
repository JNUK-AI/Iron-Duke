------------------------ MODULE SmpServerLifecycle ------------------------
\* Models 4-worker SMP read/commit lock exclusion and supervised restart.

EXTENDS Naturals

CONSTANTS Workers, MaxGen

VARIABLES
    readers,
    writer,
    mounted,
    gen

vars == <<readers, writer, mounted, gen>>

Init ==
    /\ readers = 0
    /\ writer = FALSE
    /\ mounted = TRUE
    /\ gen = 1

StartRead ==
    /\ mounted
    /\ ~writer
    /\ readers < Workers
    /\ readers' = readers + 1
    /\ UNCHANGED <<writer, mounted, gen>>

FinishRead ==
    /\ readers > 0
    /\ readers' = readers - 1
    /\ UNCHANGED <<writer, mounted, gen>>

StartCommit ==
    /\ mounted
    /\ ~writer
    /\ readers = 0
    /\ gen < MaxGen
    /\ writer' = TRUE
    /\ UNCHANGED <<readers, mounted, gen>>

FinishCommit ==
    /\ writer
    /\ writer' = FALSE
    /\ gen' = gen + 1
    /\ UNCHANGED <<readers, mounted>>

ShutdownOrCrash ==
    /\ mounted
    /\ ~writer
    /\ readers = 0
    /\ mounted' = FALSE
    /\ UNCHANGED <<readers, writer, gen>>

RestartRecover ==
    /\ ~mounted
    /\ mounted' = TRUE
    /\ UNCHANGED <<readers, writer, gen>>

Next ==
    \/ StartRead
    \/ FinishRead
    \/ StartCommit
    \/ FinishCommit
    \/ ShutdownOrCrash
    \/ RestartRecover

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ readers \in 0..Workers
    /\ writer \in BOOLEAN
    /\ mounted \in BOOLEAN
    /\ gen \in 1..MaxGen

ReadWriteExclusive ==
    writer => (readers = 0)

GenerationPositive ==
    gen >= 1

=============================================================================
