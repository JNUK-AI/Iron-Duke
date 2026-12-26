---------------------------- MODULE BootEnvFallback ----------------------------
\* Abstract state machine modelling one-shot trial Boot Environment evaluation,
\* automatic fallback to active and known-good slots, and fail-closed halting.

EXTENDS Naturals

VARIABLES
    phase,        \* "start", "trial_done", "active_done", "booted", "halted"
    trialArmed,   \* True before a trial slot attempt consumes the one-shot pin
    trialOk,      \* Nondeterministic health of trial environment
    activeOk,     \* Nondeterministic health of active environment
    fallbackOk,   \* Nondeterministic health of fallback environment
    chosenRole    \* "none", "trial", "active", or "fallback"

vars == <<phase, trialArmed, trialOk, activeOk, fallbackOk, chosenRole>>

Init ==
    /\ phase = "start"
    /\ trialArmed \in BOOLEAN
    /\ trialOk \in BOOLEAN
    /\ activeOk \in BOOLEAN
    /\ fallbackOk \in BOOLEAN
    /\ chosenRole = "none"

TryTrial ==
    /\ phase = "start"
    /\ trialArmed
    /\ trialArmed' = FALSE
    /\ IF trialOk
          THEN /\ phase' = "booted"
               /\ chosenRole' = "trial"
          ELSE /\ phase' = "trial_done"
               /\ chosenRole' = "none"
    /\ UNCHANGED <<trialOk, activeOk, fallbackOk>>

SkipDisarmedTrial ==
    /\ phase = "start"
    /\ ~trialArmed
    /\ phase' = "trial_done"
    /\ UNCHANGED <<trialArmed, trialOk, activeOk, fallbackOk, chosenRole>>

TryActive ==
    /\ phase = "trial_done"
    /\ IF activeOk
          THEN /\ phase' = "booted"
               /\ chosenRole' = "active"
          ELSE /\ phase' = "active_done"
               /\ chosenRole' = "none"
    /\ UNCHANGED <<trialArmed, trialOk, activeOk, fallbackOk>>

TryFallback ==
    /\ phase = "active_done"
    /\ IF fallbackOk
          THEN /\ phase' = "booted"
               /\ chosenRole' = "fallback"
          ELSE /\ phase' = "halted"
               /\ chosenRole' = "none"
    /\ UNCHANGED <<trialArmed, trialOk, activeOk, fallbackOk>>

DoneStutter ==
    /\ phase \in {"booted", "halted"}
    /\ UNCHANGED vars

Next ==
    \/ TryTrial
    \/ SkipDisarmedTrial
    \/ TryActive
    \/ TryFallback
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in {"start", "trial_done", "active_done", "booted", "halted"}
    /\ trialArmed \in BOOLEAN
    /\ trialOk \in BOOLEAN
    /\ activeOk \in BOOLEAN
    /\ fallbackOk \in BOOLEAN
    /\ chosenRole \in {"none", "trial", "active", "fallback"}

BootedSlotAlwaysHealthy ==
    phase = "booted" =>
        \/ (chosenRole = "trial" /\ trialOk)
        \/ (chosenRole = "active" /\ activeOk)
        \/ (chosenRole = "fallback" /\ fallbackOk)

TrialDisarmedAfterAttempt ==
    phase /= "start" => ~trialArmed

HaltedOnlyWhenAllUnhealthy ==
    phase = "halted" => (~trialOk /\ ~activeOk /\ ~fallbackOk) \/ (~trialArmed /\ ~activeOk /\ ~fallbackOk)

=============================================================================
