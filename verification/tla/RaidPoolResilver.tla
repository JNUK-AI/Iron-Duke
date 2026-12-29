---------------------------- MODULE RaidPoolResilver ----------------------------
\* Abstract state machine modelling order-independent VDEV assembly, degraded
\* RAID-Z2 quorum, free-stripe skipping, and online promotion after resilvering.

EXTENDS FiniteSets, Naturals

CONSTANTS MemberCount, MaxFaults, TotalStripes

VARIABLES
    assembled,         \* True once shuffled VDEV labels bound canonical slots
    memberHealth,      \* "online", "faulted", or "resilvering" per slot
    poolMode,          \* "healthy", "degraded", or "offline"
    cursor,            \* Next stripe index processed by resilvering
    rebuiltAllocated,  \* Set of allocated stripes rebuilt cleanly
    writtenStripes,    \* Set of all stripes written during resilvering
    targetSlot,        \* Replacement slot currently rebuilding (0 when none)
    promotedSlot       \* Most recently promoted online slot (0 when none)

Members == 1..MemberCount
Stripes == 1..TotalStripes
AllocatedStripes == {1, 3}
FreeStripes == Stripes \ AllocatedStripes

vars == <<assembled, memberHealth, poolMode, cursor, rebuiltAllocated, writtenStripes, targetSlot, promotedSlot>>

OnlineCount(mh) == Cardinality({m \in Members : mh[m] = "online"})

ModeOf(mh) ==
    IF MemberCount - OnlineCount(mh) > MaxFaults THEN "offline"
    ELSE IF OnlineCount(mh) = MemberCount THEN "healthy"
    ELSE "degraded"

Init ==
    /\ assembled = FALSE
    /\ memberHealth = [m \in Members |-> "online"]
    /\ poolMode = "healthy"
    /\ cursor = 1
    /\ rebuiltAllocated = {}
    /\ writtenStripes = {}
    /\ targetSlot = 0
    /\ promotedSlot = 0

AssembleShuffled ==
    /\ ~assembled
    /\ assembled' = TRUE
    /\ UNCHANGED <<memberHealth, poolMode, cursor, rebuiltAllocated, writtenStripes, targetSlot, promotedSlot>>

FailMember(m) ==
    /\ assembled
    /\ memberHealth[m] = "online"
    /\ LET nextMh == [memberHealth EXCEPT ![m] = "faulted"]
       IN /\ memberHealth' = nextMh
          /\ poolMode' = ModeOf(nextMh)
    /\ promotedSlot' = IF promotedSlot = m THEN 0 ELSE promotedSlot
    /\ UNCHANGED <<assembled, cursor, rebuiltAllocated, writtenStripes, targetSlot>>

StartResilver(m) ==
    /\ assembled
    /\ targetSlot = 0
    /\ memberHealth[m] = "faulted"
    /\ LET nextMh == [memberHealth EXCEPT ![m] = "resilvering"]
       IN /\ ModeOf(nextMh) /= "offline"
          /\ memberHealth' = nextMh
          /\ poolMode' = ModeOf(nextMh)
          /\ targetSlot' = m
          /\ cursor' = 1
          /\ rebuiltAllocated' = {}
          /\ promotedSlot' = 0
    /\ UNCHANGED <<assembled, writtenStripes>>

ProcessResilverStripe ==
    /\ targetSlot \in Members
    /\ poolMode /= "offline"
    /\ cursor \in Stripes
    /\ LET isAlloc == cursor \in AllocatedStripes
       IN /\ rebuiltAllocated' = IF isAlloc THEN rebuiltAllocated \cup {cursor} ELSE rebuiltAllocated
          /\ writtenStripes' = IF isAlloc THEN writtenStripes \cup {cursor} ELSE writtenStripes
    /\ cursor' = cursor + 1
    /\ UNCHANGED <<assembled, memberHealth, poolMode, targetSlot, promotedSlot>>

CompleteResilver ==
    /\ targetSlot \in Members
    /\ cursor = TotalStripes + 1
    /\ rebuiltAllocated = AllocatedStripes
    /\ LET nextMh == [memberHealth EXCEPT ![targetSlot] = "online"]
       IN /\ memberHealth' = nextMh
          /\ poolMode' = ModeOf(nextMh)
    /\ promotedSlot' = targetSlot
    /\ targetSlot' = 0
    /\ cursor' = 1
    /\ UNCHANGED <<assembled, rebuiltAllocated, writtenStripes>>

OfflineStutter ==
    /\ poolMode = "offline"
    /\ UNCHANGED vars

Next ==
    \/ AssembleShuffled
    \/ \E m \in Members : FailMember(m)
    \/ \E m \in Members : StartResilver(m)
    \/ ProcessResilverStripe
    \/ CompleteResilver
    \/ OfflineStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ assembled \in BOOLEAN
    /\ memberHealth \in [Members -> {"online", "faulted", "resilvering"}]
    /\ poolMode \in {"healthy", "degraded", "offline"}
    /\ cursor \in 1..(TotalStripes + 1)
    /\ rebuiltAllocated \subseteq AllocatedStripes
    /\ writtenStripes \subseteq Stripes
    /\ targetSlot \in 0..MemberCount
    /\ promotedSlot \in 0..MemberCount

DegradedQuorumWithinParity ==
    poolMode = "degraded" => (MemberCount - OnlineCount(memberHealth)) <= MaxFaults

ExcessFailuresFailClosed ==
    (MemberCount - OnlineCount(memberHealth)) > MaxFaults => poolMode = "offline"

FreeStripesNeverWritten ==
    (writtenStripes \cap FreeStripes) = {}

OnlinePromotionRequiresAllocatedRebuilt ==
    (promotedSlot \in Members) => (rebuiltAllocated = AllocatedStripes /\ memberHealth[promotedSlot] = "online")

=============================================================================
