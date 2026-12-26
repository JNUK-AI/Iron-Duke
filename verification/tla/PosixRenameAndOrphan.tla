------------------------ MODULE PosixRenameAndOrphan ------------------------
\* Abstract state machine modelling cycle-free directory rename transitions
\* and deferred orphan inode reclamation until final descriptor closure.

EXTENDS Naturals

CONSTANTS Root

VARIABLES
    parent,         \* Parent directory mapping over {1, 2, 3} (0 denotes root)
    linkCount,      \* Hard link count for the tracked regular file (0..2)
    openFds,        \* Active open descriptor count (0..2)
    orphanPending,  \* True when unlinked while open descriptors remain
    reclaimed       \* True once linkCount = 0 and openFds = 0

Dirs == {1, 2, 3}
vars == <<parent, linkCount, openFds, orphanPending, reclaimed>>

\* Bounded ancestor test across three directories.
IsAncestor(anc, cand) ==
    \/ anc = cand
    \/ parent[cand] = anc
    \/ (parent[cand] \in Dirs /\ parent[parent[cand]] = anc)

\* Multi-hop reachability proving every directory terminates at 0 without cycles.
ReachesRoot(d) ==
    \/ parent[d] = 0
    \/ (parent[d] \in Dirs /\ parent[parent[d]] = 0)
    \/ (parent[d] \in Dirs /\ parent[parent[d]] \in Dirs /\ parent[parent[parent[d]]] = 0)

Init ==
    /\ parent = [d \in Dirs |-> IF d = Root THEN 0 ELSE IF d = 2 THEN Root ELSE 2]
    /\ linkCount = 1
    /\ openFds = 0
    /\ orphanPending = FALSE
    /\ reclaimed = FALSE

RenameDir(src, dst) ==
    /\ src \in Dirs \ {Root}
    /\ dst \in Dirs
    /\ ~IsAncestor(src, dst)
    /\ parent[src] /= dst
    /\ parent' = [parent EXCEPT ![src] = dst]
    /\ UNCHANGED <<linkCount, openFds, orphanPending, reclaimed>>

OpenFile ==
    /\ ~reclaimed
    /\ openFds < 2
    /\ openFds' = openFds + 1
    /\ UNCHANGED <<parent, linkCount, orphanPending, reclaimed>>

UnlinkFile ==
    /\ linkCount > 0
    /\ LET nextLinks == linkCount - 1
       IN /\ linkCount' = nextLinks
          /\ IF nextLinks = 0 /\ openFds > 0
                THEN /\ orphanPending' = TRUE
                     /\ reclaimed' = FALSE
             ELSE IF nextLinks = 0 /\ openFds = 0
                THEN /\ orphanPending' = FALSE
                     /\ reclaimed' = TRUE
             ELSE /\ orphanPending' = orphanPending
                  /\ reclaimed' = reclaimed
    /\ UNCHANGED <<parent, openFds>>

CloseFile ==
    /\ openFds > 0
    /\ LET nextFds == openFds - 1
       IN /\ openFds' = nextFds
          /\ IF linkCount = 0 /\ nextFds = 0
                THEN /\ orphanPending' = FALSE
                     /\ reclaimed' = TRUE
             ELSE /\ orphanPending' = orphanPending
                  /\ reclaimed' = reclaimed
    /\ UNCHANGED <<parent, linkCount>>

DoneStutter ==
    /\ reclaimed
    /\ UNCHANGED vars

FailedUnlink ==
    /\ linkCount > 0
    /\ UNCHANGED vars

FailedRename(src, dst) ==
    /\ src \in Dirs \ {Root}
    /\ dst \in Dirs
    /\ UNCHANGED vars

Next ==
    \/ \E s, d \in Dirs : RenameDir(s, d)
    \/ \E s, d \in Dirs : FailedRename(s, d)
    \/ OpenFile
    \/ UnlinkFile
    \/ FailedUnlink
    \/ CloseFile
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ parent \in [Dirs -> 0..3]
    /\ linkCount \in 0..2
    /\ openFds \in 0..2
    /\ orphanPending \in BOOLEAN
    /\ reclaimed \in BOOLEAN

DirectoryTreeAcyclic ==
    \A d \in Dirs : parent[d] /= d /\ ReachesRoot(d)

OpenUnlinkedNeverReclaimed ==
    (linkCount = 0 /\ openFds > 0) => (~reclaimed /\ orphanPending)

ClosedZeroLinkReclaimed ==
    reclaimed => (linkCount = 0 /\ openFds = 0 /\ ~orphanPending)

=============================================================================
