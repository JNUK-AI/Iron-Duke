--------------------------- MODULE ProvenanceChain ---------------------------
\* Models append-only provenance sequencing and unbroken hash-chain linkage.

EXTENDS Naturals

CONSTANTS MaxLen

VARIABLES
    length,
    headSeq,
    headHash,
    prevHash,
    chainValid

vars == <<length, headSeq, headHash, prevHash, chainValid>>

Init ==
    /\ length = 0
    /\ headSeq = 0
    /\ headHash = 0
    /\ prevHash = 0
    /\ chainValid = TRUE

AppendValid ==
    /\ chainValid
    /\ length < MaxLen
    /\ prevHash' = headHash
    /\ headSeq' = headSeq + 1
    /\ headHash' = headHash + 1
    /\ length' = length + 1
    /\ chainValid' = TRUE

DetectTamper ==
    /\ length > 0
    /\ chainValid
    /\ chainValid' = FALSE
    /\ UNCHANGED <<length, headSeq, headHash, prevHash>>

Stutter ==
    /\ (length = MaxLen \/ ~chainValid)
    /\ UNCHANGED vars

Next ==
    \/ AppendValid
    \/ DetectTamper
    \/ Stutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ length \in 0..MaxLen
    /\ headSeq \in 0..MaxLen
    /\ headHash \in 0..MaxLen
    /\ prevHash \in 0..MaxLen
    /\ chainValid \in BOOLEAN

MonotonicSequence ==
    headSeq = length

UnbrokenChainLink ==
    (length > 0 /\ chainValid) => (prevHash + 1 = headHash)

=============================================================================
