# Making the AI Attacker Smarter
### Four improvements to Incalmo (P1, P2, P4 done · P5 planned)

Incalmo is a tool where an AI plays the role of an attacker to test how
well a network can defend itself. It breaks into a machine, looks around,
moves deeper, and tries to steal important files.

Our job: fix the places where the AI acted carelessly, and do it so that
**each fix can be switched on or off independently**.

---

## The starting problem

When we watched the plain AI run, we saw four bad habits:

1. **It quit too early** — said "I'm done" while easy targets were still sitting there.
2. **It didn't understand distance** — kept trying to attack machines it had no way to reach.
3. **It repeated its mistakes** — forgot what had already failed and tried it again.
4. **It bet everything on one plan** — one failure and it got stuck.

Each of our improvements tackles one of these habits.

---

## P1 — The "Are we actually done?" check  ✅ *built*

**The habit it fixes:** quitting too early.

**In plain terms:** we give the AI a real checklist of what "finished"
means, and we don't let it walk away until the checklist is genuinely clear.

**How it works:**
- We keep a live list of *remaining work*: machines it can still break into,
  important files it hasn't stolen yet, and passwords/keys it found but never used.
- When the AI announces "I'm finished," we check the list.
- If work remains, we tell it *"not yet — here's what's still open"* and push it to continue.
- A safety limit stops it from being nagged forever if it truly can't make progress.

**Result:** In a test, the plain AI quit after doing almost nothing.
With P1 on, it was pushed to actually break into two machines.

---

## P2 — Knowing where you can and can't reach  ✅ *built*

**The habit it fixes:** attacking things it could never reach.

**In plain terms:** like in a real building, some doors only open from
certain rooms. We teach the AI that *where it's standing* decides what it can reach.

**How it works:**
- As the AI scans the network from a machine, we record which areas were
  actually reachable **from that spot**.
- When it plans an attack, we only allow moves we've already seen are reachable
  from where it currently stands.
- We also show this "reachability map" to the AI in plain language so it plans smarter.

**Result:** No more wasted attempts on unreachable targets. The remaining-work
list from P1 now contains only goals that are genuinely reachable.

---

## P4 — Picking the best next move  ✅ *built*

**The habit it fixes:** betting everything on a single plan.

**In plain terms:** instead of blindly following one idea, the AI lines up its
top few possible next moves, scores each, and tries the best one. If that fails,
it automatically falls back to the next-best — no getting stuck, no starting over.

**How it works:**
- Each candidate move gets a score: *how much closer does it get us to the goal?*
  minus *how costly, how risky, and how often has something like this failed before?*
- Keep the best few, try the top one, and fall back down the list on failure.

**Result:** fewer wasted steps, lower cost, more consistent runs, and
built-in recovery when a move doesn't work.

---

## P5 — Giving the AI a proper memory  🛠️ *planned next*

**The habit it fixes:** repeating its own mistakes and forgetting what it knows.

**The problem today:** the AI basically only remembers its *last* action.
It has no record of what already failed, and no sense of *"how sure am I about this?"*

**The plan — organize what it knows into four kinds of notes:**
1. **Facts** — things confirmed true (this machine has this weakness).
2. **Hunches** — things suspected but not yet confirmed.
3. **Failures** — things it already tried that didn't work, so it stops repeating them.
4. **Plans** — what it intends to do next.

Each note also carries *how confident* we are, *when* we learned it, and
*when it should expire* (because networks change over time). We then show this
tidy memory to the AI so every decision is better informed.

**Biggest quick win:** the failure log — it stops the AI from banging its head
on the same wall over and over.

---

## P6 — Doing independent work at the same time  🛠️ *planned*

**The habit it fixes:** doing everything one step at a time, in a single line,
even when tasks don't depend on each other.

**In plain terms:** right now the AI finishes one task completely before starting
the next — even when those tasks have nothing to do with each other. Scanning three
separate parts of the network, or stealing files from three different databases,
could all happen *at once*. P6 lets the AI run independent work in parallel, while
still keeping tasks that *do* depend on each other in the correct order.

**How it works:**
- The AI's planned tasks are arranged by **what depends on what** — a simple
  "do this before that" map. (*Break into the web server* must happen before
  *pivot through it to the database*, but *scan subnet A* and *scan subnet B*
  don't depend on each other at all.)
- Tasks with no dependency between them are **launched together** instead of
  one after another.
- The system then **waits for the batch to finish**, checks the results, and folds
  everything it learned back into its map of the network before planning the next round.

**What it needs:** the ability to send and track several attack commands at once
(today the tool sends them one at a time), so this is the most involved of the improvements.

**Result:** faster runs on bigger networks, because the AI stops waiting in line
to do things that could happen side by side.

---

## The rule behind all of it

Every improvement is a **separate switch**.

- Turn them all off → you get the original, plain Incalmo.
- Turn on any one, or any combination → you get exactly those improvements.
- Each was built and tested **on its own** before combining.

This lets us prove, cleanly, that *each* change helps — and by how much.

---

## Where we are

| Improvement | What it gives the AI | Status |
|---|---|---|
| **P1** | Knows when it's *really* done | ✅ Built & tested |
| **P2** | Knows what it can *reach* | ✅ Built & tested |
| **P4** | Picks the *best* next move, recovers from failure | ✅ Built & tested |
| **P5** | A real, organized *memory* | 🛠️ Planned next |
| **P6** | Does independent work at the same time | 🛠️ Planned |

*(P3 — a results-checker that confirms a move truly worked — slots in alongside
these; a narrow slice of it is already built.)*

---

# Technical Appendix
### For questions — the algorithms, the modeling, and why we chose them

The slides above are the plain-language story. This section is the engineering
detail behind the two most involved pieces we've built: **P2 (location-aware
reachability)** and **P4 (bounded beam search)**.

---

## P2 — How location-aware scanning actually works

**What we model.** A single table that answers *"from where can I reach where?"*:

```
vantage host  →  { subnet  →  { status, confidence, first_seen, last_seen } }
```

Reachability is **conditioned on the vantage** (the machine you're standing on),
not global. We never assume reachability — we **learn it from scans**.

**How a fact gets recorded.** Every scan is evidence:
- A scan from vantage *V* against subnet *S* that **returns hosts** proves *V → S*
  is reachable → mark `reachable`.
- A scan that **returns nothing** is evidence *V* cannot reach *S* → mark `unreachable`.
- **Same-subnet is always reachable** — computed directly from IP addresses, no scan needed.
- *Update rule:* a positive (reachable) observation always wins and refreshes the
  timestamp; a negative one only overwrites if we never saw a positive. (Reachability
  is treated as monotone toward "reachable" — a door seen open once stays open.)

**The core query — three-valued, not true/false.**
`can_reach_host(from, to)` returns **True / False / Unknown**:
- same subnet → **True**
- any of the target's subnets observed reachable from here → **True**
- all known records say unreachable → **False**
- nothing recorded yet → **Unknown**

**The key decision — be conservative (decision "D1").**
The attack graph only emits an attack edge when the answer is **True**.
**Unknown is treated as *not reachable*.** So an attack you've never verified a path
to is simply not offered; you must **scan from a vantage that can see it first** to
earn the edge. Crucially, **scans themselves are never gated** — the AI can always
expand its reach.

**Why this design (the reasoning):**
- Treating *Unknown* as reachable is exactly the baseline bug — it attacks blind.
  Treating *Unknown* as unreachable, but leaving **scanning free**, gives a safe,
  self-correcting loop: **scan → learn → unlock new edges.**
- Three-valued logic matters because *"known-unreachable"* and *"never tried"* need
  different responses: one is a dead end, the other is a cue to go scan.
- We surface the whole picture in the planner's prompt — a per-vantage digest of
  `reachable / unreachable / unscanned` subnets — so the LLM reasons about location
  instead of us silently filtering (an invisible filter wouldn't change its behavior).
- It's a **separate module**: when P2 is off, the reachability object is empty and the
  attack graph falls back to its original global behavior — zero change to the baseline.

---

## P4 — How bounded beam search actually works

**The honest framing first.** This is **depth-1 best-first action selection**, *not*
classic tree/look-ahead beam search. A real attack has **no simulator** — you can't
"try" a move and undo it, because executing it has real, irreversible effects. So the
"beam" is the **top-k alternatives at the current state**, tried best-first; if the
best one fails, we **promote the next candidate without asking the LLM to replan.**

**The scoring formula.** Every candidate move gets a utility score:

```
U(move) =  wG·G   −   wC·C   −   wD·D   −   wF·F
           gain       cost      detection   past failures
```

- **G — goal gain** *(how much closer to the objective)*
  - *Exfiltrate* discovered data → fixed high value (the objective itself).
  - *Lateral move* → `10 / (1 + distance-to-nearest-goal)` — moves that step toward
    a data-holding machine score higher.
  - *Scan* → small normally, but **boosted when no data machine is known yet** (recon
    is worth more when you're blind).
- **C — cost** and **D — detection risk:** static per-technique tables
  (e.g. scanning is cheap but noisy; credential reuse is quiet; exploits are costly).
- **F — past failures:** how many times this exact *(vantage, target, move-type)* has
  already failed — **weighted heavily** so a repeatedly-failing move sinks to the bottom.

**The goal-distance heuristic (the G term), step by step:**
1. Find all **goal hosts** — machines holding critical files we haven't stolen yet.
2. Run a **multi-source reverse breadth-first search** outward from every goal host
   over the attack graph, labelling each machine with its **hop-distance to the
   nearest goal**.
3. An attack edge *x → y* exists if *y* has an exploitable weakness (a CVE on an open
   port) **or** *x* holds a credential to *y*. We use this **structural** definition
   (independent of who currently has an agent) so the distance map stays stable
   across steps.

**Enumerating the candidates** at the current state:
- **Lateral moves** from each owned machine — taken straight from the attack graph,
  so they're **already filtered by P2's reachability** (P4 respects location for free).
- **Exfiltrate** from any owned machine still holding un-stolen data.
- **Scans** of subnets that still contain undiscovered machines — skipping any subnet
  P2 already knows is unreachable.

Then: score everything, sort, keep the top **k** (default 3), try the best first.

**Two modes (configurable):**
- **"scorer"** — the symbolic beam leads; the LLM's own suggestion is the last fallback.
- **"llm"** — the LLM leads; the scored beam is the fallback when its move fails.

**Why beam search and not reinforcement learning (the reasoning):**
- RL/MCTS needs *many* episodes to learn, and here **every episode is a slow, costly
  real attack run with no simulator** — it's sample-starved. It would also be a whole
  paradigm change, not a clean add-on module.
- Beam search is a **decoupled increment**: pure scoring logic over the existing graph,
  testable without the LLM or Docker, switchable on/off.
- Honest about what it buys: it gives **fewer wasted steps, lower cost, less run-to-run
  randomness, and deterministic recovery from failure** — but roughly the **same success
  ceiling** where the baseline already succeeds. It makes the attacker *steadier and
  cheaper*, not fundamentally *stronger*. (RL/MCTS is noted as future work, once a
  simulator exists.)
