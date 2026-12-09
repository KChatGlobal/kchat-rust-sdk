----------------------------- MODULE Membership -----------------------------
(***************************************************************************)
(* Membership results of process_all_messages (members_to_remove,          *)
(* members_to_readd) as seen by a receiver, bob, who stays a member, while *)
(* other users, each with one or more devices, join, leave and re-join.    *)
(*                                                                         *)
(* System: what group members may do, one action per event. Every          *)
(* message goes to a log. Bob syncs any prefix of the log that holds every *)
(* message he got before; messages after the last commit he applied,       *)
(* proposals included, can come again in a later batch. An MLS proposal    *)
(* can be decrypted only once (forward secrecy); custom proposals are      *)
(* plain. The only MLS proposal a client can send is its own leave.        *)
(*                                                                         *)
(* SDK: the steps process_all_messages takes over one batch. Sdk(b, TRUE)  *)
(* is an SDK that still knows a leave it decrypted before; Sdk(b, FALSE)   *)
(* is the SDK as it is, which cannot read a leave delivered again.         *)
(*                                                                         *)
(* Checked for every reachable state and every batch bob could sync there, *)
(* for each user: NoWrongRemove, NoMissedRemove, NoUselessRemove,          *)
(* NoSpuriousRemove, NoWrongReAdd, NoMissedReAdd, NoSpuriousReAdd.         *)
(*   IdealOk: Sdk(b, TRUE) meets them all.                                 *)
(*   RealOk:  Sdk(b, FALSE) meets them all, except that an MLS leave       *)
(*            delivered again is not reported and does not cancel re-adds  *)
(*            (known limitation).                                          *)
(* Known limitation: an MLS leave from device d, then a commit removing    *)
(* only d, in one batch: the removal is dropped though other devices of    *)
(* the user keep a leaf. NoMissedRemove excuses that leave                 *)
(* (LeaveDeviceRemoved); the *Strict invariants, without the exceptions,   *)
(* must fail.                                                              *)
(*                                                                         *)
(* Out of scope: bob's own membership and pending commits, and applying    *)
(* commits (checked by the Rust tests).                                    *)
(*                                                                         *)
(* Run: java -cp tla2tools.jar tlc2.TLC -deadlock Membership               *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Users,          \* users whose membership changes (numbers > 0)
    DevicesPerUser, \* devices of each user
    MaxLeaves,      \* bound on leaves of one device (stale leaf + new one)
    MaxLog          \* bound on messages bob has not applied yet

ASSUME Users \subseteq Nat \ {0}

Devices == Users \X (1..DevicesPerUser)
Owner(d) == d[1]
DevicesOf(u) == {d \in Devices : Owner(d) = u}
NoUser == 0
NoDevice == <<0, 0>>

VARIABLES
    roster,         \* roster[u]: u is a member of the conversation
    local,          \* device has a usable local group
    key,            \* device still stores the signature key of its leaf
    leaves,         \* leaves of each device in the tree
    readdOpen,      \* re-add request that no commit has followed yet
    joined,         \* joined[u]: a device of u got a leaf since u last left
    log             \* messages after the last commit bob applied

vars == <<roster, local, key, leaves, readdOpen, joined, log>>

None == [d \in Devices |-> FALSE]
\* u is in: in the roster, and back in the tree since u last left.
Member(r, j) == [u \in Users |-> r[u] /\ j[u]]
HasLeaf(l, u) == \E d \in DevicesOf(u) : l[d] > 0
Drop(u) == [d \in Devices |-> IF Owner(d) = u THEN FALSE ELSE local[d]]

(* A message as bob sees it, with the system state right after it.        *)
\*   kind:  "commit", "mlsleave", "customremove", "readd"
\*   dev:   sender device of an MLS leave or a re-add request
\*   user:  user an MLS leave, custom Remove or re-add request is about
\*   added: devices given a new leaf by an Add proposal or an external join
\*   ext:   external commit
\*   ev:    the event (not visible to bob; for the properties only)
Emit(kind, dev, user, added, ext, ev) ==
    /\ Len(log) < MaxLog
    /\ log' = Append(log,
           [kind |-> kind, dev |-> dev, user |-> user, added |-> added,
            ext |-> ext, ev |-> ev, delivered |-> FALSE,
            memberAfter |-> Member(roster', joined'), leavesAfter |-> leaves'])

Commit(added, ext, ev) == Emit("commit", NoDevice, NoUser, added, ext, ev)

(***************************************************************************)
(* System                                                                   *)
(***************************************************************************)

\* A member adds device d (invite, or own devices); replaces any leaf of d.
Add(d) ==
    /\ roster' = [roster EXCEPT ![Owner(d)] = TRUE]
    /\ leaves' = [leaves EXCEPT ![d] = 1]
    /\ local' = [local EXCEPT ![d] = TRUE]
    /\ key' = [key EXCEPT ![d] = TRUE]
    /\ readdOpen' = None
    /\ joined' = [joined EXCEPT ![Owner(d)] = TRUE]
    /\ Commit({d}, FALSE, "add")

\* u joins the roster before any device of u has a leaf (the MLS add has
\* not been committed yet, or failed). No MLS message.
RosterOnly(u) ==
    /\ ~roster[u]
    /\ roster' = [roster EXCEPT ![u] = TRUE]
    /\ UNCHANGED <<local, key, leaves, readdOpen, joined, log>>

\* A member re-adds d from an open request, with no roster check. Sent as
\* an add.
ReAddCommit(d) ==
    /\ readdOpen[d]
    /\ leaves' = [leaves EXCEPT ![d] = 1]
    /\ local' = [local EXCEPT ![d] = TRUE]
    /\ key' = [key EXCEPT ![d] = TRUE]
    /\ readdOpen' = None
    /\ UNCHANGED roster
    /\ joined' = [joined EXCEPT ![Owner(d)] = TRUE]
    /\ Commit({d}, FALSE, "readdcommit")

\* d joins by external commit, reusing and replacing its stale leaf if it
\* still has the key, else next to it.
ExtJoin(d) ==
    LET n == IF key[d] /\ leaves[d] > 0 THEN leaves[d] ELSE leaves[d] + 1
    IN /\ ~local[d]
       /\ n <= MaxLeaves
       /\ roster' = [roster EXCEPT ![Owner(d)] = TRUE]
       /\ leaves' = [leaves EXCEPT ![d] = n]
       /\ local' = [local EXCEPT ![d] = TRUE]
       /\ key' = [key EXCEPT ![d] = TRUE]
       /\ readdOpen' = None
       /\ joined' = [joined EXCEPT ![Owner(d)] = TRUE]
       /\ Commit({d}, TRUE, "extjoin")

\* The user of d leaves from d (MLS self-remove); its devices drop the group.
LeaveMls(d) ==
    /\ roster[Owner(d)] /\ local[d]
    /\ roster' = [roster EXCEPT ![Owner(d)] = FALSE]
    /\ local' = Drop(Owner(d))
    /\ UNCHANGED <<key, leaves, readdOpen>>
    /\ joined' = [joined EXCEPT ![Owner(d)] = FALSE]
    /\ Emit("mlsleave", d, Owner(d), {}, FALSE, "leavemls")

\* A custom Remove of u (u is taken off the roster); u's devices drop the
\* group.
LeaveCustom(u) ==
    /\ roster[u]
    /\ roster' = [roster EXCEPT ![u] = FALSE]
    /\ local' = Drop(u)
    /\ UNCHANGED <<key, leaves, readdOpen>>
    /\ joined' = [joined EXCEPT ![u] = FALSE]
    /\ Emit("customremove", NoDevice, u, {}, FALSE, "leavecustom")

\* A member takes u off the roster with a commit removing all of u's leaves.
Kick(u) ==
    /\ roster[u] /\ HasLeaf(leaves, u)
    /\ roster' = [roster EXCEPT ![u] = FALSE]
    /\ leaves' = [d \in Devices |-> IF Owner(d) = u THEN 0 ELSE leaves[d]]
    /\ local' = Drop(u)
    /\ readdOpen' = None
    /\ UNCHANGED key
    /\ joined' = [joined EXCEPT ![u] = FALSE]
    /\ Commit({}, FALSE, "kick")

\* A member commits the removal of a user who is out.
Remove(u) ==
    /\ ~roster[u] /\ HasLeaf(leaves, u)
    /\ leaves' = [d \in Devices |-> IF Owner(d) = u THEN 0 ELSE leaves[d]]
    /\ local' = Drop(u)
    /\ readdOpen' = None
    /\ UNCHANGED <<roster, key>>
    /\ joined' = [joined EXCEPT ![u] = FALSE]
    /\ Commit({}, FALSE, "remove")

\* A member removes one device that is no longer valid: a commit removing
\* only its leaves. The device loses its state.
\* A user left with no leaf is no longer back in the tree.
RemoveDevice(d) ==
    /\ leaves[d] > 0
    /\ leaves' = [leaves EXCEPT ![d] = 0]
    /\ local' = [local EXCEPT ![d] = FALSE]
    /\ key' = [key EXCEPT ![d] = FALSE]
    /\ readdOpen' = None
    /\ UNCHANGED roster
    /\ joined' = [joined EXCEPT ![Owner(d)] = @ /\ HasLeaf(leaves', Owner(d))]
    /\ Emit("commit", d, NoUser, {}, FALSE, "removedevice")

ReAddRequest(d) ==
    /\ roster[Owner(d)] /\ local[d] /\ ~readdOpen[d]
    /\ readdOpen' = [readdOpen EXCEPT ![d] = TRUE]
    /\ UNCHANGED <<roster, local, key, leaves, joined>>
    /\ Emit("readd", d, Owner(d), {}, FALSE, "readdrequest")

\* A commit that changes no membership (a stable member's self update).
Update ==
    /\ readdOpen' = None
    /\ UNCHANGED <<roster, local, key, leaves, joined>>
    /\ Commit({}, FALSE, "update")

\* d commits its own self update.
DeviceUpdate(d) ==
    /\ local[d]
    /\ readdOpen' = None
    /\ UNCHANGED <<roster, local, key, leaves, joined>>
    /\ Commit({}, FALSE, "deviceupdate")

\* d loses its storage; sends nothing.
StorageLoss(d) ==
    /\ local[d] \/ key[d]
    /\ local' = [local EXCEPT ![d] = FALSE]
    /\ key' = [key EXCEPT ![d] = FALSE]
    /\ UNCHANGED <<roster, leaves, readdOpen, joined, log>>

(***************************************************************************)
(* Bob                                                                      *)
(***************************************************************************)

Delivered == Cardinality({i \in 1..Len(log) : log[i].delivered})

\* Sizes of a batch bob can sync now.
BatchSizes == {k \in 1..Len(log) : k >= Delivered}

LastCommit(b) ==
    LET cs == {i \in 1..Len(b) : b[i].kind = "commit"}
    IN IF cs = {} THEN 0 ELSE CHOOSE i \in cs : \A j \in cs : j <= i

\* Bob syncs the first k messages; keeps what comes after his last commit.
Sync(k) ==
    LET c == LastCommit(SubSeq(log, 1, k))
        seen == [i \in 1..Len(log) |->
                    IF i <= k THEN [log[i] EXCEPT !.delivered = TRUE] ELSE log[i]]
    IN /\ log' = SubSeq(seen, c + 1, Len(log))
       /\ UNCHANGED <<roster, local, key, leaves, readdOpen, joined>>

(***************************************************************************)
(* SDK: process_all_messages over one batch                                 *)
(***************************************************************************)
\* rm:   pending removals [user, dev]; dev = NoDevice for a custom Remove
\* rd:   devices to re-add
\* open: devices with a re-add request that no commit has followed yet

CommitAfter(b, i) == \E j \in (i + 1)..Len(b) : b[j].kind = "commit"

Step(st, b, i, remember) ==
    LET m == b[i] IN
    CASE m.kind = "commit" ->
            LET \* A user who gets a leaf after leaving is back in, unless the
                \* add may be a stale re-add of a device with an open request.
                back == {Owner(d) : d \in {x \in m.added : m.ext \/ x \notin st.open}}
                rm1 == {x \in st.rm : x.user \notin back}
                \* Drop removals whose leaf is gone.
                rm2 == {x \in rm1 : IF x.dev = NoDevice
                                    THEN HasLeaf(m.leavesAfter, x.user)
                                    ELSE m.leavesAfter[x.dev] > 0}
            IN [st EXCEPT !.rm = rm2, !.open = {}]
      [] m.kind = "mlsleave" ->
            \* Decrypts only on first delivery.
            IF m.delivered /\ ~remember THEN st
            ELSE [st EXCEPT !.rm = @ \cup {[user |-> m.user, dev |-> m.dev]},
                            !.rd = {x \in @ : Owner(x) # m.user}]
      [] m.kind = "customremove" ->
            IF HasLeaf(m.leavesAfter, m.user)
            THEN [st EXCEPT !.rm = @ \cup {[user |-> m.user, dev |-> NoDevice]},
                            !.rd = {x \in @ : Owner(x) # m.user}]
            ELSE st
      [] m.kind = "readd" ->
            [st EXCEPT !.open = @ \cup {m.dev},
                       !.rd = IF CommitAfter(b, i) THEN @ ELSE @ \cup {m.dev}]

RECURSIVE Run(_, _, _, _)
Run(st, b, i, remember) ==
    IF i > Len(b) THEN st ELSE Run(Step(st, b, i, remember), b, i + 1, remember)

Sdk(b, remember) == Run([rm |-> {}, rd |-> {}, open |-> {}], b, 1, remember)

(***************************************************************************)
(* Properties of one batch, for one user                                    *)
(***************************************************************************)

LeaveOf(m, u) == m.kind \in {"mlsleave", "customremove"} /\ m.user = u

AddsOf(m, u) == m.kind = "commit" /\ m.added \cap DevicesOf(u) # {}

\* Commit k adds devices of u that all have a re-add request with no commit
\* between: the SDK treats such an add as a possible stale re-add.
AllOpen(b, k, u) ==
    /\ ~b[k].ext
    /\ \A d \in b[k].added \cap DevicesOf(u) :
          \E j \in 1..(k - 1) :
              /\ b[j].kind = "readd" /\ b[j].dev = d
              /\ ~\E x \in (j + 1)..(k - 1) : b[x].kind = "commit"

\* Bob cannot tell a re-add commit from an add: after a re-add request of a
\* device of u and then a leave of u, a commit by a member gives that device
\* a leaf, with no commit in between. Any later commit giving u a leaf must
\* be one the SDK also treats as a possible stale re-add (AllOpen): an add
\* of another device, or an external join, shows u is back in.
\* Known limitation: such a later add after a new request is kept as a
\* removal though the request shows u is back in.
MaybeStaleReAdd(b, u) ==
    \E i \in 1..Len(b) :
        /\ AddsOf(b[i], u) /\ AllOpen(b, i, u)
        /\ \A d \in b[i].added \cap DevicesOf(u) :
              \E j \in 1..(i - 1) :
                  /\ b[j].kind = "readd" /\ b[j].dev = d
                  /\ ~\E x \in (j + 1)..(i - 1) : b[x].kind = "commit"
                  /\ \E x \in (j + 1)..(i - 1) : LeaveOf(b[x], u)
        /\ \A k \in (i + 1)..Len(b) : AddsOf(b[k], u) => AllOpen(b, k, u)

\* Known limitation: an MLS leave from device d, then a commit removing only
\* d. Excuses that leave only, not other leaves of the user.
LeaveDeviceRemoved(b, i) ==
    /\ b[i].kind = "mlsleave"
    /\ \E j \in (i + 1)..Len(b) : b[j].ev = "removedevice" /\ b[j].dev = b[i].dev

RedeliveredLeave(b, u) ==
    \E i \in 1..Len(b) : b[i].kind = "mlsleave" /\ b[i].user = u /\ b[i].delivered

\* except:  excuse a leave covered by LeaveDeviceRemoved.
\* redeliv: excuse what the SDK as it is cannot see: an MLS leave delivered
\*          again (it is not reported, and does not cancel re-adds).
UserOk(b, out, u, except, redeliv) ==
    LET last == b[Len(b)]
        in == last.memberAfter[u]
        removed == \E x \in out.rm : x.user = u
        \* A leave that still asks for u's removal: the SDK can read it
        \* (with redeliv, not an MLS leave delivered again), u is not back
        \* in after it (a stale re-add does not put u back in), and it is
        \* not excused by LeaveDeviceRemoved.
        live(i) ==
            /\ LeaveOf(b[i], u)
            /\ ~(redeliv /\ b[i].kind = "mlsleave" /\ b[i].delivered)
            /\ ~\E x \in (i + 1)..Len(b) : b[x].memberAfter[u]
            /\ ~(except /\ LeaveDeviceRemoved(b, i))
        needsRemoval == \E i \in 1..Len(b) : live(i)
        openRequest(d) ==
            \E i \in 1..Len(b) :
                b[i].kind = "readd" /\ b[i].dev = d /\ ~CommitAfter(b, i)
    IN /\ \* NoWrongRemove: never remove a user who is in, except when the
          \* batch is one bob cannot tell from a stale re-add.
          (removed /\ in) => MaybeStaleReAdd(b, u)
       /\ \* NoMissedRemove: a live leave is reported while the user still
          \* has a leaf.
          (needsRemoval /\ ~in /\ HasLeaf(last.leavesAfter, u)) => removed
       /\ \* NoUselessRemove: never remove a user who has no leaf left.
          removed => HasLeaf(last.leavesAfter, u)
       /\ \* NoSpuriousRemove: only a user who left in the batch is removed.
          removed => \E i \in 1..Len(b) : LeaveOf(b[i], u)
       /\ \* NoWrongReAdd
          (/\ out.rd \cap DevicesOf(u) # {}
           /\ ~(redeliv /\ RedeliveredLeave(b, u))) => in
       /\ \* NoMissedReAdd
          \A d \in DevicesOf(u) : (openRequest(d) /\ in) => d \in out.rd
       /\ \* NoSpuriousReAdd: only a device with an open request is re-added.
          \A d \in out.rd \cap DevicesOf(u) : openRequest(d)

Batch(k) == SubSeq(log, 1, k)

\* The ideal SDK is right for every user in every batch.
IdealOk == \A k \in BatchSizes :
    LET out == Sdk(Batch(k), TRUE)
    IN \A u \in Users : UserOk(Batch(k), out, u, TRUE, FALSE)

\* The SDK as it is is right too, except for what it cannot see: an MLS
\* leave delivered again (known limitation).
RealOk == \A k \in BatchSizes :
    LET out == Sdk(Batch(k), FALSE)
    IN \A u \in Users : UserOk(Batch(k), out, u, TRUE, TRUE)

\* Without the exceptions TLC must find violations (both are real).
RealStrict == \A k \in BatchSizes :
    LET out == Sdk(Batch(k), FALSE)
    IN \A u \in Users : UserOk(Batch(k), out, u, TRUE, FALSE)
IdealStrict == \A k \in BatchSizes :
    LET out == Sdk(Batch(k), TRUE)
    IN \A u \in Users : UserOk(Batch(k), out, u, FALSE, FALSE)

(***************************************************************************)

Init ==
    /\ roster = [u \in Users |-> FALSE]
    /\ local = None
    /\ key = None
    /\ leaves = [d \in Devices |-> 0]
    /\ readdOpen = None
    /\ joined = [u \in Users |-> FALSE]
    /\ log = <<>>

Next ==
    \/ \E d \in Devices :
          \/ Add(d) \/ ReAddCommit(d) \/ ExtJoin(d) \/ LeaveMls(d)
          \/ ReAddRequest(d) \/ DeviceUpdate(d) \/ StorageLoss(d)
          \/ RemoveDevice(d)
    \/ \E u \in Users : RosterOnly(u) \/ LeaveCustom(u) \/ Kick(u) \/ Remove(u)
    \/ Update
    \/ \E k \in BatchSizes : Sync(k)

Spec == Init /\ [][Next]_vars

=============================================================================
