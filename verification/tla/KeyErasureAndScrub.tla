---------------------------- MODULE KeyErasureAndScrub ----------------------------
\* Abstract state machine modelling independent subvolume key wrapping, irreversible
\* cryptographic erasure on shred, and bounded-batch online scrubbing with isolation.

EXTENDS FiniteSets, Naturals

CONSTANTS MaxParity, MaxWrapGen

VARIABLES
    keyState,           \* "empty", "active", or "shredded" per subvolume
    wrapGen,            \* Monotonic key-wrap generation per subvolume
    keyZeroed,          \* True once wrapped key material is overwritten with zeros
    decryptAllowed,     \* True only if last decrypt attempt succeeded
    stripeCorruptCount, \* Number of damaged shards observed on each stripe
    stripeStatus        \* "clean", "healed", or "isolated" per stripe

Subvols == 1..2
Stripes == 1..2
KeyStates == {"empty", "active", "shredded"}
StripeStates == {"clean", "healed", "isolated"}

vars == <<keyState, wrapGen, keyZeroed, decryptAllowed, stripeCorruptCount, stripeStatus>>

Init ==
    /\ keyState = [s \in Subvols |-> "empty"]
    /\ wrapGen = [s \in Subvols |-> 0]
    /\ keyZeroed = [s \in Subvols |-> TRUE]
    /\ decryptAllowed = [s \in Subvols |-> FALSE]
    /\ stripeCorruptCount = [st \in Stripes |-> 0]
    /\ stripeStatus = [st \in Stripes |-> "clean"]

WrapSubvolKey(s) ==
    /\ keyState[s] = "empty"
    /\ keyState' = [keyState EXCEPT ![s] = "active"]
    /\ wrapGen' = [wrapGen EXCEPT ![s] = 1]
    /\ keyZeroed' = [keyZeroed EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<decryptAllowed, stripeCorruptCount, stripeStatus>>

RotateSubvolKey(s) ==
    /\ keyState[s] = "active"
    /\ wrapGen[s] < MaxWrapGen
    /\ wrapGen' = [wrapGen EXCEPT ![s] = wrapGen[s] + 1]
    /\ UNCHANGED <<keyState, keyZeroed, decryptAllowed, stripeCorruptCount, stripeStatus>>

ShredSubvolKey(s) ==
    /\ keyState[s] = "active"
    /\ keyState' = [keyState EXCEPT ![s] = "shredded"]
    /\ keyZeroed' = [keyZeroed EXCEPT ![s] = TRUE]
    /\ decryptAllowed' = [decryptAllowed EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<wrapGen, stripeCorruptCount, stripeStatus>>

AttemptDecrypt(s) ==
    /\ decryptAllowed' = [decryptAllowed EXCEPT ![s] = (keyState[s] = "active")]
    /\ UNCHANGED <<keyState, wrapGen, keyZeroed, stripeCorruptCount, stripeStatus>>

InjectCorruption(st, count) ==
    /\ count \in 1..(MaxParity + 1)
    /\ stripeCorruptCount[st] = 0
    /\ stripeCorruptCount' = [stripeCorruptCount EXCEPT ![st] = count]
    /\ stripeStatus' = [stripeStatus EXCEPT ![st] = "clean"]
    /\ UNCHANGED <<keyState, wrapGen, keyZeroed, decryptAllowed>>

ScrubHealStripe(st) ==
    /\ stripeCorruptCount[st] > 0
    /\ stripeCorruptCount[st] <= MaxParity
    /\ stripeCorruptCount' = [stripeCorruptCount EXCEPT ![st] = 0]
    /\ stripeStatus' = [stripeStatus EXCEPT ![st] = "healed"]
    /\ UNCHANGED <<keyState, wrapGen, keyZeroed, decryptAllowed>>

ScrubIsolateStripe(st) ==
    /\ stripeCorruptCount[st] > 0
    /\ stripeStatus' = [stripeStatus EXCEPT ![st] = "isolated"]
    /\ UNCHANGED <<keyState, wrapGen, keyZeroed, decryptAllowed, stripeCorruptCount>>

Next ==
    \/ \E s \in Subvols : WrapSubvolKey(s)
    \/ \E s \in Subvols : RotateSubvolKey(s)
    \/ \E s \in Subvols : ShredSubvolKey(s)
    \/ \E s \in Subvols : AttemptDecrypt(s)
    \/ \E st \in Stripes : \E c \in 1..(MaxParity + 1) : InjectCorruption(st, c)
    \/ \E st \in Stripes : ScrubHealStripe(st)
    \/ \E st \in Stripes : ScrubIsolateStripe(st)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ keyState \in [Subvols -> KeyStates]
    /\ wrapGen \in [Subvols -> 0..MaxWrapGen]
    /\ keyZeroed \in [Subvols -> BOOLEAN]
    /\ decryptAllowed \in [Subvols -> BOOLEAN]
    /\ stripeCorruptCount \in [Stripes -> 0..(MaxParity + 1)]
    /\ stripeStatus \in [Stripes -> StripeStates]

NoPostShredDecryption ==
    \A s \in Subvols : keyState[s] = "shredded" => (~decryptAllowed[s] /\ keyZeroed[s])

WrapGenerationBounded ==
    \A s \in Subvols : keyState[s] = "active" => wrapGen[s] >= 1

HealedStripeZeroDamage ==
    \A st \in Stripes : stripeStatus[st] = "healed" => stripeCorruptCount[st] = 0

ExcessDamageIsolatedFailClosed ==
    \A st \in Stripes : stripeCorruptCount[st] > MaxParity => stripeStatus[st] /= "healed"

=============================================================================
