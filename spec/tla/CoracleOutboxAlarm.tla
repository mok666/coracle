---------------------------- MODULE CoracleOutboxAlarm ----------------------------
(***************************************************************************)
(* Adapter 1 (Cloudflare DO + ctx.facets) delivery path of P3: the Parent  *)
(* Cluster DO commits a write, delivers it to the Child Facet through a    *)
(* durable outbox, and resumes unfinished deliveries from one on-demand    *)
(* alarm. See docs/adr/0003-cloudflare-effect-journal-and-on-demand-alarm.md *)
(*                                                                         *)
(* The Parent may stop (eviction, crash) between any two steps: it then    *)
(* loses its memory (the in-flight delivery), but keeps its durable state  *)
(* (committed writes, the outbox, the alarm). RPCs to the facet may fail   *)
(* (partition), and the partition eventually heals.                        *)
(*                                                                         *)
(*   Commit      outbox rows + safety-net alarm, one atomic DO write       *)
(*   StartRpc    take the outbox head batch (FIFO per facet)               *)
(*   RpcApplied  the facet applies the batch (idempotent, RV-guarded)      *)
(*   Ack         the Parent deletes the delivered rows                     *)
(*   RpcFail     the RPC fails: back off, the alarm retries                *)
(*   Rearm       one alarm at the next deadline, or none at all            *)
(*   AlarmFire   the alarm resumes delivery                                *)
(*   Throw       a run throws: the alarm handler catches it and re-arms    *)
(*   Stop        the Parent loses its memory                               *)
(*   AlarmLost   the platform gives up on an alarm whose handler crashed   *)
(*               PlatformRetries times in a row                            *)
(*   Wake        the DO wakes up (any request): the constructor re-plans   *)
(*               a missing alarm from the durable deadlines                *)
(*                                                                         *)
(* Writes are numbered 1..c in commit order; the facet holds the prefix    *)
(* 1..f, the outbox holds a+1..c.                                          *)
(***************************************************************************)

EXTENDS Naturals

CONSTANTS
    MaxWrites,      \* Writes the Parent commits
    MaxStops,       \* Parent stops (memory loss)
    MaxFails,       \* RPC failures besides a partition
    MaxThrows,      \* Runs that throw (caught by the alarm handler)
    PlatformRetries \* Consecutive crashed alarm runs after which the platform drops it

VARIABLES
    c,              \* durable: writes committed by the Parent
    a,              \* durable: writes acknowledged (deleted from the outbox)
    f,              \* durable (facet SQLite): writes applied by the facet
    alarm,          \* durable: an alarm is armed
    pc,             \* Parent memory: "idle" | "deliver" | "rpc" | "ack" | "rearm"
    batch,          \* Parent memory: last write of the in-flight batch
    partitioned,    \* the facet is unreachable
    stops,
    fails,
    throws,
    byAlarm,        \* Parent memory: the current run is the alarm handler
    streak,         \* durable (platform): consecutive crashed alarm runs
    lost            \* the platform dropped the alarm

vars == <<c, a, f, alarm, pc, batch, partitioned, stops, fails, throws, byAlarm, streak, lost>>
aux == <<throws, byAlarm, streak, lost>>

Max(x, y) == IF x >= y THEN x ELSE y

Init ==
    /\ c = 0 /\ a = 0 /\ f = 0
    /\ alarm = FALSE
    /\ pc = "idle"
    /\ batch = 0
    /\ partitioned \in BOOLEAN
    /\ stops = 0 /\ fails = 0
    /\ throws = 0 /\ byAlarm = FALSE /\ streak = 0 /\ lost = FALSE

TypeOK ==
    /\ c \in 0..MaxWrites /\ a \in 0..MaxWrites /\ f \in 0..MaxWrites
    /\ alarm \in BOOLEAN
    /\ pc \in {"idle", "deliver", "rpc", "ack", "rearm"}
    /\ batch \in 0..MaxWrites
    /\ partitioned \in BOOLEAN
    /\ stops \in 0..MaxStops /\ fails \in 0..MaxFails
    /\ throws \in 0..MaxThrows /\ byAlarm \in BOOLEAN
    /\ streak \in 0..MaxStops /\ lost \in BOOLEAN

\* A request commits a write. The outbox rows and the safety-net alarm are one atomic
\* write (no await between transactionSync and setAlarm). Delivery starts if idle.
Commit ==
    /\ c < MaxWrites
    /\ c' = c + 1
    /\ alarm' = TRUE
    /\ pc' = IF pc = "idle" THEN "deliver" ELSE pc
    /\ UNCHANGED <<a, f, batch, partitioned, stops, fails, aux>>

\* deliverNow(): the head batch of the outbox, or nothing left to deliver.
StartRpc ==
    /\ pc = "deliver"
    /\ IF a < c
          THEN pc' = "rpc" /\ batch' = c
          ELSE pc' = "rearm" /\ batch' = batch
    /\ UNCHANGED <<c, a, f, alarm, partitioned, stops, fails, aux>>

\* The facet applies the batch; RV-guarded upserts make a replay a no-op.
RpcApplied ==
    /\ pc = "rpc"
    /\ ~partitioned
    /\ f' = Max(f, batch)
    /\ pc' = "ack"
    /\ UNCHANGED <<c, a, alarm, batch, partitioned, stops, fails, aux>>

Ack ==
    /\ pc = "ack"
    /\ a' = Max(a, batch)
    /\ pc' = "deliver"
    /\ UNCHANGED <<c, f, alarm, batch, partitioned, stops, fails, aux>>

RpcFail ==
    /\ pc = "rpc"
    /\ \/ partitioned /\ fails' = fails
       \/ fails < MaxFails /\ fails' = fails + 1
    /\ pc' = "rearm"
    /\ UNCHANGED <<c, a, f, alarm, batch, partitioned, stops, aux>>

\* rearm(): exactly one alarm while anything is undelivered, none otherwise.
Rearm ==
    /\ pc = "rearm"
    /\ alarm' = (a < c)
    /\ pc' = "idle"
    /\ byAlarm' = FALSE
    /\ streak' = 0
    /\ UNCHANGED <<c, a, f, batch, partitioned, stops, fails, throws, lost>>

\* The alarm handler runs; the alarm stays set until the handler re-plans it
\* (a handler that stops is retried by the platform).
AlarmFire ==
    /\ pc = "idle"
    /\ alarm
    /\ pc' = "deliver"
    /\ byAlarm' = TRUE
    /\ UNCHANGED <<c, a, f, alarm, batch, partitioned, stops, fails, throws, streak, lost>>

\* A run throws (e.g. a facet dump fails while the runtime is rebuilt). The alarm
\* handler catches it and re-arms with backoff; a request's commit had armed already.
Throw ==
    /\ throws < MaxThrows
    /\ pc /= "idle"
    /\ throws' = throws + 1
    /\ alarm' = (alarm \/ a < c)
    /\ pc' = "idle"
    /\ byAlarm' = FALSE
    /\ streak' = 0
    /\ UNCHANGED <<c, a, f, batch, partitioned, stops, fails, lost>>

\* The Parent crashes mid-run (no handler code runs). A crashed alarm run counts
\* towards the platform's retry limit.
Stop ==
    /\ stops < MaxStops
    /\ pc /= "idle"
    /\ stops' = stops + 1
    /\ pc' = "idle"
    /\ byAlarm' = FALSE
    /\ streak' = IF byAlarm THEN streak + 1 ELSE streak
    /\ UNCHANGED <<c, a, f, alarm, batch, partitioned, fails, throws, lost>>

AlarmLost ==
    /\ pc = "idle"
    /\ alarm
    /\ streak >= PlatformRetries
    /\ alarm' = FALSE
    /\ lost' = TRUE
    /\ streak' = 0
    /\ UNCHANGED <<c, a, f, pc, batch, partitioned, stops, fails, throws, byAlarm>>

\* The constructor of the next DO instance (any request) re-plans a missing alarm.
Wake ==
    /\ pc = "idle"
    /\ lost
    /\ alarm' = (a < c)
    /\ lost' = FALSE
    /\ UNCHANGED <<c, a, f, pc, batch, partitioned, stops, fails, throws, byAlarm, streak>>

Heal ==
    /\ partitioned
    /\ partitioned' = FALSE
    /\ UNCHANGED <<c, a, f, alarm, pc, batch, stops, fails, aux>>

Next ==
    \/ Commit \/ StartRpc \/ RpcApplied \/ Ack \/ RpcFail
    \/ Rearm \/ AlarmFire \/ Throw \/ Stop \/ AlarmLost \/ Wake \/ Heal

Spec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(StartRpc) /\ WF_vars(RpcApplied) /\ WF_vars(Ack) /\ WF_vars(RpcFail)
    /\ WF_vars(Rearm) /\ WF_vars(AlarmFire) /\ WF_vars(Heal)
    \* Assumption: a DO whose alarm the platform dropped is eventually woken again.
    /\ WF_vars(Wake)

----------------------------------------------------------------------------
(* Safety *)
----------------------------------------------------------------------------

\* The facet holds a prefix of the committed writes (FIFO, nothing uncommitted), and
\* only applied writes leave the outbox.
P3_OutboxPrefix == a <= f /\ f <= c

\* Every undelivered write is covered by an alarm, unless the platform dropped it
\* after repeated crashes; then the next wake-up re-plans it. No stop and no thrown
\* run strands the outbox.
P3_NoStrandedOutbox == (a < c) => (alarm \/ lost)

----------------------------------------------------------------------------
(* Liveness *)
----------------------------------------------------------------------------

\* Every committed write reaches the facet and leaves the outbox, and the alarm is
\* then disarmed for good (no empty re-arming).
P3_OutboxConvergence == <>[](a = c /\ f = c /\ ~alarm)

=============================================================================
