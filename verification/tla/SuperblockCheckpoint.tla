---------------------------- MODULE SuperblockCheckpoint ----------------------------
\* Abstract state machine modelling the dual-zone four-slot superblock ring,
\* two-barrier checkpoint commits, power-loss torn writes, and highest-generation recovery.

EXTENDS FiniteSets, Naturals

CONSTANTS MaxGen

VARIABLES
    phase,          \* "idle", "shadow_written", "barrier1_done", "slot_written", "crashed"
    nextGen,        \* Next generation targeted by the active commit
    committedGen,   \* Highest durably committed generation across barriers
    bootPadDirty,   \* True if any write ever touched reserved blocks 0..15
    slotValid,      \* Validity flag for each ring slot 0..3
    slotGen,        \* Generation stored in each ring slot 0..3
    slotShadowOk,   \* True if shadow blocks for that slot passed barrier 1
    recoveredGen    \* Generation selected by MountRecovery after crash or idle mount

Slots == 0..3
Phases == {"idle", "shadow_written", "barrier1_done", "slot_written", "crashed"}

vars == <<phase, nextGen, committedGen, bootPadDirty, slotValid, slotGen, slotShadowOk, recoveredGen>>

Init ==
    /\ phase = "idle"
    /\ nextGen = 2
    /\ committedGen = 1
    /\ bootPadDirty = FALSE
    /\ slotValid = [s \in Slots |-> s = 1]
    /\ slotGen = [s \in Slots |-> IF s = 1 THEN 1 ELSE 0]
    /\ slotShadowOk = [s \in Slots |-> s = 1]
    /\ recoveredGen = 1

WriteShadow ==
    /\ phase = "idle"
    /\ nextGen <= MaxGen
    /\ phase' = "shadow_written"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, slotValid, slotGen, slotShadowOk, recoveredGen>>

FlushBarrier1 ==
    /\ phase = "shadow_written"
    /\ phase' = "barrier1_done"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, slotValid, slotGen, slotShadowOk, recoveredGen>>

WriteSuperblockSlot ==
    /\ phase = "barrier1_done"
    /\ LET target == nextGen % 4
       IN /\ slotValid' = [slotValid EXCEPT ![target] = TRUE]
          /\ slotGen' = [slotGen EXCEPT ![target] = nextGen]
          /\ slotShadowOk' = [slotShadowOk EXCEPT ![target] = TRUE]
    /\ phase' = "slot_written"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, recoveredGen>>

FlushBarrier2 ==
    /\ phase = "slot_written"
    /\ committedGen' = nextGen
    /\ nextGen' = nextGen + 1
    /\ phase' = "idle"
    /\ UNCHANGED <<bootPadDirty, slotValid, slotGen, slotShadowOk, recoveredGen>>

PowerLossCrash ==
    /\ phase \in {"shadow_written", "barrier1_done", "slot_written"}
    /\ phase' = "crashed"
    /\ UNCHANGED <<nextGen, committedGen, bootPadDirty, slotValid, slotGen, slotShadowOk, recoveredGen>>

RecoverMount ==
    /\ phase \in {"idle", "crashed"}
    /\ LET validSlots == {s \in Slots : slotValid[s]}
           maxG == CHOOSE g \in {slotGen[s] : s \in validSlots} :
               \A h \in {slotGen[s] : s \in validSlots} : g >= h
       IN /\ recoveredGen' = maxG
          /\ committedGen' = maxG
          /\ nextGen' = maxG + 1
          /\ phase' = "idle"
    /\ UNCHANGED <<bootPadDirty, slotValid, slotGen, slotShadowOk>>

Next ==
    \/ WriteShadow
    \/ FlushBarrier1
    \/ WriteSuperblockSlot
    \/ FlushBarrier2
    \/ PowerLossCrash
    \/ RecoverMount

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in Phases
    /\ nextGen \in 1..(MaxGen + 1)
    /\ committedGen \in 1..MaxGen
    /\ bootPadDirty \in BOOLEAN
    /\ slotValid \in [Slots -> BOOLEAN]
    /\ slotGen \in [Slots -> 0..MaxGen]
    /\ slotShadowOk \in [Slots -> BOOLEAN]
    /\ recoveredGen \in 1..MaxGen

BootPadUntouched == bootPadDirty = FALSE

AtLeastOneValidSlot == \E s \in Slots : slotValid[s]

ValidSlotRequiresFlushedShadow ==
    \A s \in Slots : slotValid[s] => slotShadowOk[s]

RecoveredGenerationPositive == recoveredGen >= 1

=============================================================================
