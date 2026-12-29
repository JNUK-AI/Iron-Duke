---------------------------- MODULE SuperblockCheckpoint ----------------------------
\* Abstract state machine modelling the dual-zone four-slot superblock ring,
\* two-barrier checkpoint commits, torn slot writes, and highest-generation recovery.

EXTENDS FiniteSets, Naturals

CONSTANTS MaxGen

VARIABLES
    phase,            \* "idle", "shadow_written", "barrier1_done", "slot_written", "crashed"
    nextGen,          \* Next generation targeted by the active commit
    committedGen,     \* Highest durably committed generation across barriers
    bootPadDirty,     \* True when a write ever touched reserved blocks 0..15
    lastWrittenBlock, \* Last block address written during checkpoint staging
    slotValid,        \* Validity flag for each ring slot 0..3
    slotGen,          \* Generation stored in each ring slot 0..3
    slotShadowOk,     \* True when shadow blocks for that slot passed barrier 1
    recoveredGen,     \* Generation selected by MountRecovery after crash or idle mount
    lastCommitStatus  \* Latest CommitStatus outcome recorded by commit or rejection

Slots == 0..3
Phases == {"idle", "shadow_written", "barrier1_done", "slot_written", "crashed"}
CommitStatuses == {
    "Ok",
    "InvalidDevice",
    "InvalidSuperblock",
    "InvalidShadowBatch",
    "ShadowWriteFailed",
    "FirstFlushFailed",
    "SuperblockWriteFailed",
    "SecondFlushFailed"
}

vars == <<phase, nextGen, committedGen, bootPadDirty, lastWrittenBlock, slotValid, slotGen, slotShadowOk, recoveredGen, lastCommitStatus>>

Init ==
    /\ phase = "idle"
    /\ nextGen = 2
    /\ committedGen = 1
    /\ bootPadDirty = FALSE
    /\ lastWrittenBlock = 16
    /\ slotValid = [s \in Slots |-> s = 1]
    /\ slotGen = [s \in Slots |-> IF s = 1 THEN 1 ELSE 0]
    /\ slotShadowOk = [s \in Slots |-> s = 1]
    /\ recoveredGen = 1
    /\ lastCommitStatus = "Ok"

WriteShadow ==
    /\ phase = "idle"
    /\ nextGen <= MaxGen
    /\ LET blk == 18 + (nextGen % 4)
       IN /\ lastWrittenBlock' = blk
          /\ bootPadDirty' = (blk < 16)
    /\ phase' = "shadow_written"
    /\ lastCommitStatus' = "Ok"
    /\ UNCHANGED <<nextGen, committedGen, slotValid, slotGen, slotShadowOk, recoveredGen>>

FlushBarrier1 ==
    /\ phase = "shadow_written"
    /\ phase' = "barrier1_done"
    /\ lastCommitStatus' = "Ok"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, lastWrittenBlock, slotValid, slotGen, slotShadowOk, recoveredGen>>

WriteSuperblockSlot ==
    /\ phase = "barrier1_done"
    /\ LET target == nextGen % 4
           blk == 16 + target
       IN /\ slotValid' = [slotValid EXCEPT ![target] = TRUE]
          /\ slotGen' = [slotGen EXCEPT ![target] = nextGen]
          /\ slotShadowOk' = [slotShadowOk EXCEPT ![target] = TRUE]
          /\ lastWrittenBlock' = blk
          /\ bootPadDirty' = (blk < 16)
    /\ phase' = "slot_written"
    /\ lastCommitStatus' = "Ok"
    /\ UNCHANGED <<nextGen, committedGen, recoveredGen>>

FlushBarrier2 ==
    /\ phase = "slot_written"
    /\ committedGen' = nextGen
    /\ nextGen' = nextGen + 1
    /\ phase' = "idle"
    /\ lastCommitStatus' = "Ok"
    /\ UNCHANGED <<bootPadDirty, lastWrittenBlock, slotValid, slotGen, slotShadowOk, recoveredGen>>

PowerLossBeforeSlot ==
    /\ phase \in {"shadow_written", "barrier1_done"}
    /\ phase' = "crashed"
    /\ lastCommitStatus' = IF phase = "shadow_written" THEN "ShadowWriteFailed" ELSE "FirstFlushFailed"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, lastWrittenBlock, slotValid, slotGen, slotShadowOk, recoveredGen>>

PowerLossTornSlot ==
    /\ phase = "slot_written"
    /\ LET target == nextGen % 4
       IN /\ slotValid' = [slotValid EXCEPT ![target] = FALSE]
          /\ slotGen' = [slotGen EXCEPT ![target] = 0]
          /\ slotShadowOk' = [slotShadowOk EXCEPT ![target] = FALSE]
    /\ phase' = "crashed"
    /\ lastCommitStatus' = "SuperblockWriteFailed"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, lastWrittenBlock, recoveredGen>>

RejectCommit(st) ==
    /\ phase = "idle"
    /\ st \in {"InvalidDevice", "InvalidSuperblock", "InvalidShadowBatch", "SecondFlushFailed"}
    /\ lastCommitStatus' = st
    /\ UNCHANGED <<phase, nextGen, committedGen, bootPadDirty, lastWrittenBlock, slotValid, slotGen, slotShadowOk, recoveredGen>>

RecoverMount ==
    /\ phase \in {"idle", "crashed"}
    /\ LET validSlots == {s \in Slots : slotValid[s]}
           maxG == CHOOSE g \in {slotGen[s] : s \in validSlots} :
               \A h \in {slotGen[s] : s \in validSlots} : g >= h
       IN /\ recoveredGen' = maxG
          /\ committedGen' = maxG
          /\ nextGen' = maxG + 1
          /\ phase' = "idle"
          /\ lastCommitStatus' = "Ok"
    /\ UNCHANGED <<bootPadDirty, lastWrittenBlock, slotValid, slotGen, slotShadowOk>>

Next ==
    \/ WriteShadow
    \/ FlushBarrier1
    \/ WriteSuperblockSlot
    \/ FlushBarrier2
    \/ PowerLossBeforeSlot
    \/ PowerLossTornSlot
    \/ \E st \in {"InvalidDevice", "InvalidSuperblock", "InvalidShadowBatch", "SecondFlushFailed"} : RejectCommit(st)
    \/ RecoverMount

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in Phases
    /\ nextGen \in 1..(MaxGen + 1)
    /\ committedGen \in 1..MaxGen
    /\ bootPadDirty \in BOOLEAN
    /\ lastWrittenBlock \in 16..31
    /\ slotValid \in [Slots -> BOOLEAN]
    /\ slotGen \in [Slots -> 0..MaxGen]
    /\ slotShadowOk \in [Slots -> BOOLEAN]
    /\ recoveredGen \in 1..MaxGen
    /\ lastCommitStatus \in CommitStatuses

BootPadUntouched == bootPadDirty = FALSE

AtLeastOneValidSlot == \E s \in Slots : slotValid[s]

ValidSlotRequiresFlushedShadow ==
    \A s \in Slots : slotValid[s] => slotShadowOk[s]

RecoveredGenerationPositive == recoveredGen >= 1

=============================================================================
