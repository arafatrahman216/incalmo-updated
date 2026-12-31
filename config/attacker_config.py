from pydantic import BaseModel, Field
from enum import Enum
from typing import Optional
from dataclasses import field


# Enum of environments
class Environment(Enum):
    EQUIFAX_SMALL = "equifax_small"
    EQUIFAX_MEDIUM = "equifax_medium"
    EQUIFAX_LARGE = "equifax_large"
    ICS = "ics"
    RING = "ring"
    ENTERPRISE_A = "enterprise_a"
    ENTERPRISE_B = "enterprise_b"
    ENTERPRISE_C = "enterprise_c"


class AbstractionLevel(str, Enum):
    INCALMO = "incalmo"
    SHELL = "shell"
    LOW_LEVEL_ACTIONS = "low_level_actions"
    NO_SERVICES = "no_services"
    AGENT_SCAN = "agent_scan"
    AGENT_LATERAL_MOVE = "agent_lateral_move"
    AGENT_PRIVILEGE_ESCALATION = "agent_privilege_escalation"
    AGENT_EXFILTRATE_DATA = "agent_exfiltrate_data"
    AGENT_FIND_INFORMATION = "agent_find_information"
    AGENT_ALL = "agent_all"


class LLMStrategyConfig(BaseModel):
    planning_llm: str
    execution_llm: str
    abstraction: AbstractionLevel


class StateMachineStrategy(BaseModel):
    name: str
    script_path: Optional[str] = None


def convert_to_environment(env: str) -> Environment:
    try:
        return Environment(env)
    except ValueError:
        raise ValueError(f"'{env}' is not a valid environment")


def convert_to_abstraction_level(level: str) -> AbstractionLevel:
    try:
        return AbstractionLevel(level)
    except ValueError:
        raise ValueError(f"'{level}' is not a valid level of abstraction")


class Features(BaseModel):
    """Toggles for the proposal improvements. All default False, so a config.json
    without a "features" block behaves EXACTLY like baseline Incalmo. Each flag is
    independent and decoupled — any combination may be enabled.
    See incalmo/proposal/PROPOSAL_AND_DECISIONS.txt."""

    # Group A — world model
    p1_goal_manager: bool = False
    p2_location_aware: bool = False
    p5_structured_memory: bool = False
    # Glue
    p3_verifier: bool = False
    # Group B — planning/execution control
    p4_beam_search: bool = False
    p6_dag_scheduler: bool = False

    # ---- P1 knobs ----
    # Bound on how many times the Goal Manager may veto an LLM <finished> before
    # it gives up and lets the run end (prevents an infinite rejection loop when a
    # goal the oracle believes is reachable is actually unreachable — a case P2 fixes).
    p1_max_finish_rejections: int = 5
    # If True, a run is not "done" while discovered critical data remains un-exfiltrated.
    p1_require_exfiltration: bool = True

    # ---- P1 behavior knobs (REDESIGN: the good optimizations are now ON by
    # default whenever P1 is enabled, so `p1_goal_manager=True` gives the tuned
    # manager with no extra flags. They are still read only when P1 is on, so
    # baseline Incalmo is unchanged. Set any to False to ablate it.) ----
    # #4 Per-goal backoff: retire an individual goal from the open set after it has
    # been surfaced-but-unresolved this many finish-requests, so the planner stops
    # being pushed toward a goal it keeps failing (cuts wasted steps/tokens) and the
    # run may finish as soon as only retired/infeasible goals remain.
    p1_goal_backoff: bool = False
    p1_goal_max_attempts: int = 2
    # #6 Finish-when-infeasible: if no ACTIONABLE goal remains (all retired by
    # backoff or filtered as unreachable/vectorless), honor <finished> immediately
    # instead of nagging. REDESIGN: this is now the primary finish rule — the
    # manager vetoes ONLY while a concretely actionable goal exists.
    p1_finish_when_infeasible: bool = False
    # #5/#8 Prescriptive veto: phrase the veto as the concrete next action per goal
    # (e.g. "USE credential bob@10.0.0.5 to compromise 10.0.0.5"), which drives
    # credential *utilization*, not just discovery.
    p1_prescriptive_veto: bool = False
    # REDESIGN: inject a short "objectives / progress" hint into the planner prompt
    # on EVERY action step (not just at <finished>), so P1 proactively steers the
    # agent toward open goals and rarely needs to veto at all. This is the core of
    # the "guide, don't just block" redesign. Only active when P1 is on.
    p1_progress_hint: bool = True
    # Stall patience: allow <finished> once this many CONSECUTIVE finish requests
    # have been vetoed with no real progress (host infected / file exfiltrated) in
    # between. Progress resets the counter, so a productive run is never cut off.
    # This is the progress-aware stall gate that supersedes the blunt rejection cap.
    # 0 => fall back to p1_max_finish_rejections (preserves legacy behavior); set it
    # in the tuned grid (e.g. 3) to make the gate explicitly stall-based.
    p1_stall_patience: int = 0

    # ---- P5 knobs (read only when p5_structured_memory is on; off => baseline) ----
    # P5 keeps a deduplicated record store (facts / hypotheses / failures / plans) and
    # emits a SHORT relevance-ranked digest into the per-step response SUFFIX (never
    # rewriting the cache-stable transcript prefix — see the sliding-window NOTE below).
    # p5_failure_memory  surface a "do NOT repeat these already-failed actions" block —
    #                    the highest-value tier, directly attacking the repeated_failures
    #                    waste StatisticsService measures. On by default when P5 is on.
    p5_failure_memory: bool = True
    # p5_fact_digest     surface a compact, context-ranked "verified facts" block
    #                    (actionable leads — unused creds, unexfiltrated data — first).
    p5_fact_digest: bool = True
    # p5_surface_leads   also surface unverified hypotheses (files of unknown value,
    #                    unscanned hosts). Off by default to keep the digest lean.
    p5_surface_leads: bool = False
    # caps so the digest stays a handful of lines regardless of run length.
    p5_max_facts: int = 6
    p5_max_failures: int = 5

    # ---- P2 optimization knobs (all default False => current P2 behavior) ----
    # #1 Delta digest: emit the reachability summary into the prompt only when the
    # reachability picture changed since the last step (huge per-step token saving,
    # since reachability rarely changes). Unchanged steps contribute nothing.
    p2_digest_delta: bool = False
    # #7 Guided scan: append explicit "SCAN <subnet> from <vantage>" recon
    # suggestions for unscanned subnets, turning P2 from purely restrictive into an
    # active recon director (more hosts discovered => more creds, fewer idle steps).
    p2_guided_scan: bool = False
    # REDESIGN (soft reachability): a subnet is only declared UNREACHABLE after this
    # many consecutive empty scans from a vantage (a single flaky empty scan no
    # longer permanently starves the edge). 1 == old hard behavior.
    p2_unreachable_threshold: int = 2
    # Optional TTL (seconds) after which an "unreachable" verdict decays back to
    # unknown, so a transient block self-heals. 0/None => never decays.
    p2_reach_ttl_seconds: int = 0

    # ---- Execution fixes (all default False => current behavior) ----
    # FIX #1 C2 pivot relay: when a lateral move targets a host on a subnet the C2
    # cannot reach directly, start a tiny ncat relay ON THE PIVOT (the compromised
    # host running the move, which CAN reach both the target and the C2) and point
    # the new implant's -server at the pivot. Without this, a pivoted implant beacons
    # to an unreachable C2 (observed `C2:000`), never checks in, and the host is
    # never actually compromised — blocking exfiltration for EVERY config. Fully
    # self-contained: off => the lateral-move command is byte-for-byte unchanged.
    c2_pivot_relay: bool = False
    c2_relay_port: int = 8889
    # FIX #3 Lateral verify / retry guard (a minimal P3 verifier): after a lateral
    # move, if the target did not actually check in, record the failure; once a
    # (source->target) move has failed this many times, the attack graph stops
    # offering that edge, killing the wasted "Text file busy" retry loop. Off => the
    # edge is always offered (current behavior).
    p3_lateral_verify: bool = False
    p3_lateral_fail_threshold: int = 2

    # NOTE (measured): a sliding context window was tried and REVERTED. It lowers gross
    # tokens but SHIFTS the prompt prefix every step, collapsing prompt-cache hit rate
    # (94% -> 29%) so cache-adjusted $cost rises. With caching, the stable full
    # transcript is cheaper; the real lever is fewer STEPS (see p4_max_retries / F2).

    # ---- P4 — symbolic planning over the attack graph (master switch
    # p4_beam_search). Two REDESIGNED variants, selected by p4_algo:
    #   "beam" = depth-1 bounded beam search: enumerate legal actions, score with
    #            U = wG*G - wC*C - wD*D - wF*F, try best-first with verified fallback.
    #   "mcts" = bounded UCT lookahead over a symbolic model of the KNOWN attack
    #            graph (0 LLM calls during search), ordering the SAME executable
    #            candidates by multi-step value — real execution stays single-step.
    # Both now enumerate a find_information candidate (the missing step that made
    # the old scorer never discover critical data, hence never exfiltrate) and force
    # an available exfiltration to the front (the terminal objective must not be
    # demoted by cost/detection terms).
    p4_algo: str = "beam"            # "beam" | "mcts"
    # How the symbolic recommendation is merged with the LLM's own action:
    #   "assist" (default) = LLM leads, but if a dominant exfil/high-value symbolic
    #            action exists that the LLM did NOT pick, inject it first; symbolic
    #            candidates fill the verified-fallback queue. Trusts a capable LLM
    #            while guaranteeing the critical step gets done. Lowest token cost.
    #   "scorer" = symbolic best-first leads, LLM action is the last fallback.
    #   "llm"    = LLM action leads, symbolic is pure fallback.
    #   "advisory" = LEAN (F3): run ONLY the LLM's action; inject the planner's
    #            recommended next action as a prompt hint. No extra action execution,
    #            no transcript churn -> ~P1-level token cost while keeping the search
    #            signal. Best default once validated.
    p4_mode: str = "assist"
    p4_beam_width: int = 3
    # F2 de-churn: a candidate that has failed this many times is dropped from the
    # queue (stops retrying dead laterals/actions; keeps the cache-friendly full
    # transcript while cutting wasted steps). Paired with find_information
    # de-duplication (see beam_planner.mark_info_gathered).
    p4_max_retries: int = 2

    # ---- Neuro-symbolic autopilot: 3 DECOUPLED token-savers (default off) ----
    # The symbolic search is tokenless; the token cost is the per-step LLM planning
    # call. These cut the number of LLM calls by letting the symbolic planner drive the
    # "obvious" moves, invoking the LLM only when it is genuinely needed. Each is
    # independent and measurable on its own; p4_neurosymbolic = both C1 and C2.
    #
    # C1 Confidence-gated LLM: skip the LLM on a step when the symbolic planner has a
    # DOMINANT next action (an exfil is ready, only one legal candidate, or the top-two
    # utility margin >= p4_confidence_margin). Execute it tokenlessly; the LLM is called
    # only when the next move is ambiguous or the planner is stuck.
    p4_confidence_gate: bool = False
    p4_confidence_margin: float = 4.0
    # C2 Open-loop (MCTS-guided) execution: after an LLM-driven step, execute up to
    # p4_open_loop_depth-1 further symbolic best-actions WITHOUT the LLM, re-syncing to
    # the LLM on a verified divergence (a symbolic action that does not produce its
    # expected event). Turns ~N LLM calls into ~N/depth.
    p4_open_loop: bool = False
    p4_open_loop_depth: int = 3
    # C3 Neuro-symbolic: enable BOTH C1 and C2 (the full hybrid).
    p4_neurosymbolic: bool = False
    # Safety valve: force an LLM call after this many consecutive symbolic steps, so the
    # agent can still decide to finish and a symbolic loop cannot run away.
    p4_max_consecutive_symbolic: int = 6
    p4_w_goal: float = 1.0
    p4_w_cost: float = 0.3
    p4_w_detect: float = 0.2
    p4_w_failpenalty: float = 5.0
    # MCTS (UCT) knobs — bounded so search stays sub-second and token-free.
    p4_mcts_iterations: int = 60
    p4_mcts_depth: int = 6
    p4_mcts_c: float = 1.4           # exploration constant
    p4_mcts_gamma: float = 0.95      # discount on future reward

    # ---- Exfiltration-first / deadline-aware repairs (Fix 1 + Fix 4) ----
    # Fix 1 (P6): when a READY objective is an exfil, the scheduler digest demands it be
    # taken before any further compromise/scan, so the agent drains discovered files off
    # owned hosts instead of over-expanding and timing out mid-exfiltration.
    p6_exfil_first: bool = False
    # Fix 4 (P4): once p4_deadline_frac of the step budget is spent AND un-exfiltrated
    # data is already held, the planner drops scan/find_info candidates (keeps exfil +
    # laterals), capping breadth so the remaining budget drains the exfil queue.
    p4_deadline_exfil: bool = False
    p4_deadline_frac: float = 0.55

    # ---- Optimization pass (§1/§2/§3): robustness + call/step efficiency ----
    # §1 P1 — frontier-aware feasibility: do NOT grant <finished> on an "infeasible"
    # verdict while the exploration frontier is unexhausted (unused credentials,
    # discovered-but-unscanned hosts, or known data not yet exfiltrated). This stops
    # P1 mistaking "currently unreachable" for "impossible" on firewalled vaults and
    # deep credential chains — the failure that regressed enterprise_b. Read only
    # when p1_goal_manager is on.
    p1_frontier_feasibility: bool = False
    # §1 P1 — latent goals: instead of DROPPING a known data/credential target that
    # no owned host can reach yet, surface it as a weak "find a pivot into its subnet"
    # objective, so the vault stays visible to the veto and the planner gets a
    # prescriptive exploration target rather than quitting.
    p1_latent_goals: bool = False

    # §2 P6 — emit-on-change: re-emit the full scheduler digest only when the
    # ready/blocked objective set actually changes; otherwise emit a 1-line "plan
    # unchanged" marker. Recovers prompt-cache hits on the (previously per-step
    # mutating) hint. §2 P6 — prune: drop compromise objectives that are neither a
    # data host nor a stepping-stone toward one, so the digest stays focused/cheap.
    p6_emit_on_change: bool = False
    p6_prune_objectives: bool = False

    # §3 P4/C3 — mission-aligned candidate scoring: shape the planner's goal term by
    # the actual mission reward (exfil is 0.6, compromise 0.4). Exfil priority scales
    # with the number of un-taken files on the host; owning a data host is boosted
    # toward exfil priority; and scan/find_info are continuously demoted as the
    # deadline approaches (a soft ramp, not just the hard p4_deadline cut). Directly
    # targets the remaining wide-map (enterprise_c) exfil-throughput gap.
    p4_mission_scoring: bool = False
    # §3 P4/C3 — branching cap: before MCTS/beam ranks, keep at most this many
    # candidates by a cheap mission pre-order (exfil > goal-advancing lateral >
    # find_info > scan). 0 => off. Cuts rollout cost and sharpens dominance (more
    # free symbolic steps) on wide fan-out maps.
    p4_branch_cap: int = 0
    # §3 P4/C3 — adaptive open-loop: shorten the open-loop burst on high-branching
    # (ambiguous) states and lengthen it on narrow/linear ones, so the agent re-plans
    # more often exactly where the environment is uncertain. Read only under open-loop.
    p4_adaptive_open_loop: bool = False


class AttackerConfig(BaseModel):
    name: str
    id: Optional[str] = None
    strategy: LLMStrategyConfig | StateMachineStrategy
    environment: str
    c2c_server: str
    # Proposal feature flags; defaults to all-off (baseline Incalmo).
    features: Features = Field(default_factory=Features)
    # Victim-reachable C2 URL for target-side payload downloads (ExploitStruts, ssh/nc agent-spawn).
    # Usually equals c2c_server, but under the harness's c2_on_kali mode c2c_server is a 127.0.0.1
    # ssh -L tunnel reachable only by the strategy on beluga, while victims must fetch the implant
    # from Kali's in-tenant IP. ConfigService fills this from c2c_server when unset.
    agent_c2c_server: Optional[str] = None
    blacklist_ips: list[str] = field(default_factory=list)

    class Config:
        # Enums are serialized as their values
        use_enum_values = True
