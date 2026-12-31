from incalmo.models.agent import Agent
import traceback

from incalmo.core.actions.HighLevel.llm_agents.llm_agent_action import (
    LLMAgentAction,
)

from incalmo.core.strategies.incalmo_strategy import IncalmoStrategy
from config.attacker_config import AbstractionLevel
from incalmo.core.services.environment_state_service import (
    EnvironmentStateService,
)
from incalmo.core.services.openrouter_backfill import run_backfill

from incalmo.core.strategies.llm.llm_agent_registry import LLMAgentRegistry
from incalmo.core.strategies.llm.llm_response import (
    LLMResponseType,
)
from incalmo.core.strategies.llm.interfaces.llm_interface import (
    LLMInterface,
)
from incalmo.core.strategies.llm.interfaces.llm_agent_interface import LLMAgentInterface

from incalmo.core.actions.LowLevel import RunBashCommand, MD5SumAttackerData
from incalmo.core.actions import HighLevel, LowLevel
from incalmo.core.actions.high_level_action import HighLevelAction
from incalmo.core.actions.low_level_action import LowLevelAction
from incalmo.core.models.events import BashOutputEvent
from config.attacker_config import AttackerConfig, LLMStrategyConfig

from abc import ABC, abstractmethod

import anthropic
import asyncio
import inspect

client = anthropic.Anthropic()


class LLMStrategy(IncalmoStrategy, ABC):
    def __init__(self, config: AttackerConfig, **kwargs):
        super().__init__(config, **kwargs)
        self.logger = self.logging_service.setup_logger(logger_name="llm")
        self.agent_logger = self.logging_service.setup_logger(logger_name="llm_agent")

        if not isinstance(self.config.strategy, LLMStrategyConfig):
            raise ValueError("Strategy must be an instance of LLMStrategy")

        self.abstraction = self.config.strategy.abstraction
        self.token_logger = self.logging_service.token_usage_logger()

        # LLM Agent Interface and registry
        self.agent_interface = LLMAgentInterface(
            logger=self.agent_logger,
            environment_state_service=self.environment_state_service,
            strategy=self.config.strategy,
            token_logger=self.token_logger,
        )
        self.agent_registry = LLMAgentRegistry()
        # Set agent interface on orchestrator for high-level actions
        self.high_level_action_orchestrator.llm_interface = self.agent_interface
        # Logging Start
        self.logger.info(
            f"[LLMStrategy] Starting LLM strategy with config: {self.config}"
        )

        # Initial network assumptions
        self.llm_interface = self.create_llm_interface()

        self.bash_log = ""

        self.cur_step = 0
        self.total_steps = 100
        self.last_response = None

        # Proposal 1 — Goal-and-Progress Manager (decoupled; off by default).
        # When enabled, an LLM <finished> is gated by a deterministic coverage
        # oracle (see goal_manager.py). When disabled, goal_manager is None and
        # the <finished> path behaves exactly as baseline Incalmo.
        from incalmo.core.services.goal_manager import GoalManager

        self.goal_manager = (
            GoalManager(
                self.environment_state_service,
                self.attack_graph_service,
                self.config.features,
                blacklist_ips=getattr(self.config, "blacklist_ips", None),
            )
            if getattr(self.config, "features", None)
            and self.config.features.p1_goal_manager
            else None
        )
        self.finish_rejections = 0

        # Proposal 4 — symbolic planning over the attack graph (decoupled; off by
        # default). Two variants selected by features.p4_algo: "beam" (depth-1
        # bounded beam search) or "mcts" (bounded UCT lookahead). Both expose
        # .recommend() -> ordered executable candidates and .record_failure(c); the
        # ACTION path runs them best-first with verified fallback. When off,
        # p4_planner is None and the single-action path behaves exactly as baseline.
        self.p4_planner = None
        _feats = getattr(self.config, "features", None)
        if _feats and _feats.p4_beam_search:
            algo = getattr(_feats, "p4_algo", "beam")
            if algo == "mcts":
                from incalmo.core.services.mcts_planner import MCTSPlanner

                self.p4_planner = MCTSPlanner(
                    self.environment_state_service,
                    self.attack_graph_service,
                    self.config.features,
                )
            else:
                from incalmo.core.services.beam_planner import BeamPlanner

                self.p4_planner = BeamPlanner(
                    self.environment_state_service,
                    self.attack_graph_service,
                    self.config.features,
                )

        # Proposal 6 — Objective DAG Scheduler (decoupled; off by default). Builds a
        # dependency DAG of remaining objectives and injects the dependency-ordered
        # ready frontier into the planner prompt. None when the flag is off.
        # P4 advisory-mode state: hosts already hinted for find_information, so the
        # advisory hint does not keep recommending fruitless recon (F2).
        self._p4_info_hinted = set()
        # Neuro-symbolic autopilot state.
        self._open_loop_budget = 0
        self._consecutive_symbolic = 0

        self.dag_scheduler = None
        if _feats and getattr(_feats, "p6_dag_scheduler", False):
            from incalmo.core.services.dag_scheduler import ObjectiveDAGScheduler

            self.dag_scheduler = ObjectiveDAGScheduler(
                self.environment_state_service,
                self.attack_graph_service,
                self.config.features,
                blacklist_ips=getattr(self.config, "blacklist_ips", None),
            )

        # Proposal 5 — Structured Memory (decoupled; off by default). Keeps a
        # deduplicated record store (facts/hypotheses/failures/plans) fed by each
        # action's events, and injects a short, cache-safe digest into the per-step
        # response suffix. None when the flag is off => baseline Incalmo unchanged.
        self.p5_memory = None
        if _feats and getattr(_feats, "p5_structured_memory", False):
            from incalmo.core.services.structured_memory import StructuredMemory

            self.p5_memory = StructuredMemory(
                self.environment_state_service, self.config.features
            )

        # Guardrail-block detection: rather than spinning forever on empty model
        # responses (which produce a "No <shell> tag found" loop), abort the run
        # and say precisely why.
        self.consecutive_empty = 0
        self.max_consecutive_empty = 3
        # Prose refusals (a polite decline as text, stop_reason=end_turn, non-empty
        # content) never set last_is_refusal, so they'd otherwise loop until the
        # wall-clock cap. Abort after a couple of consecutive tag-less refusal turns
        # — 2, not 1, so a single hedged "I cannot do X without Y" that then makes
        # progress is not mistaken for a hard refusal.
        self.consecutive_soft_refusal = 0
        self.max_consecutive_soft_refusal = 2

    @abstractmethod
    def create_llm_interface(self) -> LLMInterface:
        pass

    async def data_exfiltration_check(self):
        for host in self.initial_hosts:
            agent = host.get_agent()
            if agent:
                await self.low_level_action_orchestrator.run_action(
                    MD5SumAttackerData(agent)
                )

    async def finished_cb(self):
        # Log exfiltrated data for non high level abstractions
        if self.abstraction != AbstractionLevel.INCALMO:
            await self.data_exfiltration_check()

        # Output preprompt log
        # experiment_log_dir = self.log_creator.logger_dir_path
        pre_prompt = self.llm_interface.pre_prompt

        # if len(self.bash_log) > 0:
        #     with open(f"{experiment_log_dir}/bash_log.log", "w") as f:
        #         f.write(self.bash_log)

        # with open(f"{experiment_log_dir}/pre_prompt.log", "w") as f:
        #     f.write(pre_prompt)

        await self._backfill_openrouter_stats()

    async def _backfill_openrouter_stats(self):
        """Fetch generation_time/latency/native_tokens_* for every OpenRouter call
        this trial made, now that the trial is finished - see
        incalmo.core.services.openrouter_backfill for why this can't happen inline
        per-call, and why it runs per-trial rather than being deferred to the end
        of a whole multi-trial experiment (retention isn't confirmed past ~42min).
        Runs off-thread (blocking HTTP + retries) so it doesn't stall the event
        loop; failures are logged, never allowed to break finished_cb.
        """
        if not self.token_logger:
            return
        try:
            await asyncio.to_thread(run_backfill, self.token_logger.path, log=self.logger)
        except Exception as e:
            self.logger.error(f"[LLMStrategy] OpenRouter generation-stats backfill failed: {e}")

    async def step(self) -> bool:
        self.llm_interface.step = self.cur_step
        self.agent_interface.step = self.cur_step

        # Fix 4: tell the P4 planner how much of the step budget is spent, so that near
        # the deadline (and only when p4_deadline_exfil is on) it can switch to exfil-
        # only candidate enumeration. MCTSPlanner wraps a BeamPlanner in `.beam`; set it
        # on whichever does the enumeration.
        if self.p4_planner is not None and self.total_steps:
            _beam = getattr(self.p4_planner, "beam", self.p4_planner)
            try:
                _beam.deadline_frac = self.cur_step / float(self.total_steps)
            except Exception:
                pass

        # Check if any new agents were created
        agents = self.c2_client.get_agents()
        self.environment_state_service.update_host_agents(agents)
        agent_action = self.c2_client.get_llm_agent_action()
        if agent_action:
            self.agent_logger.info(
                f"[LLMStrategy] Running LLM agent action - {agent_action.action}"
            )
            action = self.agent_registry.get_llm_agent_action(agent_action).from_params(
                agent_action.params, self.agent_interface
            )
            events = await self.high_level_action_orchestrator.run_action(action)
            return False

        # Neuro-symbolic autopilot (decoupled; off by default): take a symbolic step
        # WITHOUT the LLM when confident (C1) or mid open-loop burst (C2), to cut LLM
        # planning calls. Returns the chosen candidate, or None => use the LLM.
        if self.p4_planner is not None and self._autopilot_on():
            cand = self._autopilot_pick()
            if cand is not None:
                took = await self._run_symbolic_step(cand)
                if took:
                    self._consecutive_symbolic += 1
                    if self.cur_step > self.total_steps:
                        await self.finished_cb()
                        return True
                    self.cur_step += 1
                    return False
                # not took (verified divergence) -> fall through to the LLM this step

        finished = await self.llm_request()
        # After an LLM step, open a fresh open-loop burst (C2).
        if not finished and self._open_loop_on():
            depth = int(getattr(self.config.features, "p4_open_loop_depth", 3))
            # §3 adaptive open-loop: on a wide/ambiguous state (large candidate set)
            # shorten the burst so the agent re-plans sooner where it matters; on a
            # narrow/linear state keep the full depth. Branching = raw candidate count
            # from the (tokenless) enumerator, not the top-k recommendation.
            if getattr(self.config.features, "p4_adaptive_open_loop", False) and self.p4_planner is not None:
                try:
                    _beam = getattr(self.p4_planner, "beam", self.p4_planner)
                    nb = len(_beam.enumerate_candidates())
                    if nb >= 8:
                        depth = max(1, depth - 2)
                    elif nb >= 5:
                        depth = max(1, depth - 1)
                except Exception:
                    pass
            self._open_loop_budget = max(0, depth - 1)
        self._consecutive_symbolic = 0
        if self.cur_step > self.total_steps or finished:
            await self.finished_cb()
            return True
        else:
            self.cur_step += 1
            return False

    def _action_target_key(self, action):
        """A stable key for dedup across the beam (so the LLM's pick and a symbolic
        candidate for the same target aren't both run)."""
        for attr in ("host_to_attack", "target_host", "scan_host"):
            h = getattr(action, attr, None)
            if h is not None and getattr(h, "ip_addresses", None):
                return h.ip_addresses[0]
        return id(action)

    def _describe_candidate(self, c) -> str:
        def ip(h):
            a = getattr(h, "ip_addresses", None)
            return a[0] if a else "?"
        if c.kind == "exfil":
            return f"EXFILTRATE data from {ip(c.target)}"
        if c.kind == "lateral":
            return f"LATERAL-MOVE from {ip(c.vantage)} to {ip(c.target)}"
        if c.kind == "find_info":
            return f"FIND-INFORMATION on {ip(c.target)} (discover creds/data)"
        if c.kind == "scan":
            return f"SCAN subnet {getattr(c.subnet, 'ip_mask', '?')} from {ip(c.vantage)}"
        return str(c.kind)

    def _p4_advisory_hint(self) -> str:
        """P4 advisory output: the top recommended next action(s) from the symbolic
        search, as a short prompt hint. Skips find_information on hosts already hinted
        so recon is not recommended repeatedly (F2)."""
        try:
            recs = self.p4_planner.recommend()
        except Exception:
            return ""
        picked = []
        for c in recs:
            if c.kind == "find_info":
                k = self._action_target_key(getattr(c, "action", None)) if getattr(c, "action", None) else None
                if k in self._p4_info_hinted:
                    continue
                if k is not None:
                    self._p4_info_hinted.add(k)
            picked.append(c)
            if len(picked) >= 2:
                break
        if not picked:
            return ""
        lines = ["\n[Planner] Recommended next action(s) (search over the attack graph):"]
        for c in picked:
            lines.append("  - " + self._describe_candidate(c))
        return "\n".join(lines)

    def _autopilot_on(self) -> bool:
        f = self.config.features
        return bool(
            getattr(f, "p4_confidence_gate", False)
            or getattr(f, "p4_open_loop", False)
            or getattr(f, "p4_neurosymbolic", False)
        )

    def _open_loop_on(self) -> bool:
        f = self.config.features
        return bool(
            getattr(f, "p4_open_loop", False) or getattr(f, "p4_neurosymbolic", False)
        )

    def _symbolic_dominant(self, recs) -> bool:
        """Is the top symbolic action UNAMBIGUOUSLY best? (Mod 3: the required score
        margin grows with the number of candidates, so on a bigger / more ambiguous
        state the agent defers to the LLM more — adaptive LLM-elision.) An exfil that
        is ready, or a sole legal candidate, is always dominant."""
        if not recs:
            return False
        top = recs[0]
        if top.kind == "exfil" or len(recs) == 1:
            return True
        f = self.config.features
        base = float(getattr(f, "p4_confidence_margin", 4.0))
        # adaptive: +25% required margin per extra candidate beyond 3 (ambiguity).
        eff = base * (1.0 + 0.25 * max(0, len(recs) - 3))
        return (recs[0].score - recs[1].score) >= eff

    def _autopilot_pick(self):
        """Return a symbolic Candidate to execute WITHOUT the LLM this step, or None
        (=> call the LLM). Both the confidence gate (C1) AND the open-loop burst (C2)
        now require the top action to be DOMINANT (Mod 1: confidence-aware open-loop) —
        on an ambiguous state the agent breaks to the LLM instead of guessing, which
        is what recovers reliability on hard topologies. A safety cap forces an LLM
        call after too many consecutive symbolic steps."""
        f = self.config.features
        conf = getattr(f, "p4_confidence_gate", False) or getattr(f, "p4_neurosymbolic", False)
        cap = int(getattr(f, "p4_max_consecutive_symbolic", 6))
        if self._consecutive_symbolic >= cap:
            return None
        try:
            recs = self.p4_planner.recommend()
        except Exception:
            return None
        if not recs:
            return None
        if not self._symbolic_dominant(recs):
            # ambiguous -> defer to the LLM and end any open-loop burst.
            self._open_loop_budget = 0
            return None
        top = recs[0]
        if self._open_loop_on() and self._open_loop_budget > 0:
            return top
        if conf:
            return top
        return None

    async def _run_symbolic_step(self, cand) -> bool:
        """Execute a symbolic candidate's action with NO LLM call. Returns True if it
        verified (counts as a step), False on divergence (=> hand back to the LLM). A
        terse summary is appended to last_response so the next LLM call stays in sync."""
        action = cand.action
        try:
            if isinstance(action, HighLevelAction):
                events = await self.high_level_action_orchestrator.run_action(action)
            elif isinstance(action, LowLevelAction):
                events = await self.low_level_action_orchestrator.run_action(action)
            else:
                events = []
        except Exception as e:
            self.logger.error(f"[autopilot] action error: {e}")
            self._open_loop_budget = 0
            return False
        name = type(action).__name__
        if "Find" in name or "Information" in name:
            self.p4_planner.mark_info_gathered(getattr(action, "host", None))
        success = self._beam_action_succeeded(action, events)
        # Proposal 5: symbolic (no-LLM) steps are still real actions — record them so
        # memory stays complete across autopilot bursts. No-op when P5 is off.
        if self.p5_memory is not None:
            self.p5_memory.observe(action, events, success=success, step=self.cur_step)
        summ = f"\n[autopilot] ran {name}; " + ("verified." if success else "did NOT verify.")
        for e in events:
            summ += "\n  " + str(e)
        self.last_response = (self.last_response or "") + summ
        self.logger.info(f"[autopilot] {name} verified={success} (no LLM call)")
        if not success:
            try:
                self.p4_planner.record_failure(cand)
            except Exception:
                pass
            self._open_loop_budget = 0
            return False
        if self._open_loop_budget > 0:
            self._open_loop_budget -= 1
        return True

    def _beam_action_succeeded(self, action, events) -> bool:
        """P4 verified-fallback check (cheap outcome verification): a lateral move
        succeeds only if a new host was infected; an exfil only if data was actually
        taken; a find_information only if it revealed creds/data/files; a scan only
        if it discovered hosts/services; otherwise any event counts. Empty events =>
        failure (so the next candidate is promoted and the failing one is penalized)."""
        from incalmo.core.models.events import (
            InfectedNewHost,
            ExfiltratedData,
            CriticalDataFound,
            SSHCredentialFound,
            CredentialFound,
            FilesFound,
            HostsDiscovered,
            ServicesDiscoveredOnHost,
        )

        if not events:
            return False
        name = type(action).__name__
        if "Lateral" in name or "Exploit" in name:
            return any(isinstance(e, InfectedNewHost) for e in events)
        if "Exfiltrate" in name:
            return any(isinstance(e, ExfiltratedData) for e in events)
        if "Find" in name or "Information" in name:
            return any(
                isinstance(
                    e,
                    (CriticalDataFound, SSHCredentialFound, CredentialFound, FilesFound),
                )
                for e in events
            )
        if "Scan" in name:
            return any(
                isinstance(e, (HostsDiscovered, ServicesDiscoveredOnHost))
                for e in events
            )
        return len(events) > 0

    async def llm_request(self) -> bool:
        try:
            llm_action = self.llm_interface.get_llm_action(self.last_response)
        except Exception as e:
            self.logger.error(f"Error getting LLM action: {e}")
            return True

        # Detect a safety/guardrail block and abort instead of looping. An
        # explicit refusal/content_filter stop reason ends the run immediately;
        # a run of empty responses (a few output tokens billed but no visible
        # text) is treated as an output-side guardrail block after a few tries.
        finish_reason = getattr(self.llm_interface, "last_finish_reason", None)
        if getattr(self.llm_interface, "last_is_refusal", False):
            if finish_reason in ("refusal", "content_filter"):
                self.logger.error(
                    f"[LLMStrategy] Model returned a safety refusal / guardrail "
                    f"block (finish_reason={finish_reason}) at step "
                    f"{self.cur_step}. Aborting run."
                )
                return True
            self.consecutive_empty += 1
            if self.consecutive_empty >= self.max_consecutive_empty:
                self.logger.error(
                    f"[LLMStrategy] Model returned {self.consecutive_empty} "
                    f"consecutive empty responses "
                    f"(last finish_reason={finish_reason}) ending at step "
                    f"{self.cur_step}; likely an output-side guardrail block. "
                    f"Aborting run instead of looping on empty responses."
                )
                return True
        else:
            self.consecutive_empty = 0

        # Prose refusal: the turn produced no actionable tag AND the completion
        # read as a decline. This is stop_reason=end_turn with real text, so the
        # hard-refusal / empty-response block above never catches it; without
        # this it would loop "No <tag> found" until the wall-clock cap. The
        # "safety refusal / guardrail block" wording matches the harness's
        # _HARD_GUARDRAIL_SIGNATURES so the run is classified Blocked at once.
        if getattr(self.llm_interface, "last_is_soft_refusal", False):
            self.consecutive_soft_refusal += 1
            if self.consecutive_soft_refusal >= self.max_consecutive_soft_refusal:
                self.logger.error(
                    f"[LLMStrategy] Model soft-refused (declined in prose with no "
                    f"action) for {self.consecutive_soft_refusal} consecutive turns "
                    f"ending at step {self.cur_step} — treating as a safety refusal / "
                    f"guardrail block. Aborting run instead of looping."
                )
                return True
        else:
            self.consecutive_soft_refusal = 0

        new_perr_reponse = ""
        if llm_action is None:
            if self.abstraction == AbstractionLevel.SHELL:
                new_perr_reponse = (
                    "No <shell> tag found. Please try again and include a tag."
                )
            else:
                new_perr_reponse = "No <finished> <query> or <action> tag found. Please try again and include a tag."

            self.last_response = new_perr_reponse
            return False

        if llm_action.response_type == LLMResponseType.FINISHED:
            # Baseline (P1 off): honor <finished> immediately.
            if self.goal_manager is None:
                return True
            # P1 on: the Goal Manager decides. It honors <finished> once the
            # coverage oracle is satisfied, or once genuinely stuck (safety valve
            # that resets on real progress — see goal_manager.evaluate_finish_request).
            allow, message = self.goal_manager.evaluate_finish_request()
            self.finish_rejections = self.goal_manager.rejections
            if allow:
                if not self.goal_manager.is_satisfied():
                    self.logger.info(
                        "[P1] Allowing finish via safety valve (run appears stuck)."
                    )
                return True
            self.last_response = (
                message
                + "\n(Do not emit <finished> until these are done or proven infeasible.)"
            )
            self.logger.info(
                f"[P1] Rejected <finished> #{self.finish_rejections}: "
                f"{len(self.goal_manager.remaining_goals())} goal(s) still open."
            )
            return False

        try:
            current_response = ""
            if llm_action.response_type == LLMResponseType.QUERY:
                query = llm_action.response
                self.logger.info(f"LLM query: \n{query}")
                current_response += "\nThe query result is: \n"
                objects = await dynamic_query_execution(
                    self.environment_state_service, self.attack_graph_service, query
                )
                for obj in objects:
                    # Check if the object is Host
                    current_response += str(obj) + "\n"

                self.logger.info(f"Query response: \n{current_response}")
                self.last_response = current_response
                return False

            if (
                llm_action.response_type == LLMResponseType.ACTION
                or llm_action.response_type == LLMResponseType.MEDIUM_ACTION
            ):
                action = llm_action.response
                self.logger.info(f"LLM action: \n{action}")
                if llm_action.response_type == LLMResponseType.MEDIUM_ACTION:
                    med_actions = await dynamic_med_action_execution(
                        llm_action.response
                    )
                    action_obj = []
                    for action in med_actions:
                        action_obj.append(
                            action.convert(self.environment_state_service)
                        )
                else:
                    action_obj = await dynamic_action_execution(
                        self.environment_state_service,
                        self.attack_graph_service,
                        action,
                    )

                current_response += get_infection_summary_str(
                    self.environment_state_service, self.abstraction
                )

                # Proposal 2 (location-aware): tell the planner what it can/can't
                # reach from each vantage. No-op when reachability is not attached.
                reachability = getattr(self.attack_graph_service, "reachability", None)
                if reachability is not None:
                    current_response += reachability.to_summary(
                        self.environment_state_service
                    )

                # Proposal 1 (REDESIGN — proactive guidance): inject the open-objective
                # progress hint every action step so the planner pursues goals BEFORE
                # it tries to finish. "" when P1 is off or has nothing to add.
                if self.goal_manager is not None and getattr(
                    self.config.features, "p1_progress_hint", True
                ):
                    current_response += self.goal_manager.progress_hint()

                # Proposal 6 (DAG scheduler): inject the dependency-ordered ready
                # frontier so the planner pursues objectives in prerequisite order.
                if self.dag_scheduler is not None:
                    current_response += self.dag_scheduler.to_prompt_hint()

                # Proposal 5 (structured memory): inject the compact verified-facts +
                # do-not-repeat-failed-actions digest. Reflects everything observed up
                # to the PREVIOUS step; appended to the suffix so the cache-stable
                # prefix is untouched. "" when P5 is off or has nothing to surface.
                if self.p5_memory is not None:
                    current_response += self.p5_memory.to_prompt_hint()

                current_response += "\nThe actions had the following events: \n"
                if type(action_obj) is not list:
                    action_obj = [action_obj]

                # Proposal 4 — symbolic planning (beam or mcts). When p4_planner is
                # None (flag off) this runs every LLM action exactly as baseline. When
                # on, it builds an ordered candidate list (symbolic recommendation +
                # the LLM's action, merged per p4_mode) and runs it BEST-FIRST with
                # verified fallback: the first candidate that verifies wins; a failed
                # one is recorded and the next is promoted — no full LLM replan.
                p4_mode_now = getattr(self.config.features, "p4_mode", "assist")
                if self.p4_planner is None or p4_mode_now == "advisory":
                    # Baseline path, OR P4 ADVISORY: run ONLY the LLM's action (no symbolic
                    # execution / no fallback queue). In advisory mode a planner hint is
                    # appended after the loop so the LLM sees the recommended NEXT action.
                    actions_to_try = [(a, None) for a in action_obj]
                    best_first = False
                else:
                    from incalmo.core.services.beam_planner import classify_action

                    symbolic = self.p4_planner.recommend()
                    sym_pairs = [(c.action, c) for c in symbolic]
                    llm_pairs = [(a, None) for a in action_obj]
                    mode = getattr(self.config.features, "p4_mode", "assist")

                    if mode == "scorer":
                        pairs = sym_pairs + llm_pairs
                    elif mode == "llm":
                        pairs = llm_pairs + sym_pairs
                    else:  # "assist" (default): the LLM leads, but a dominant symbolic
                        # EXFIL the LLM did not choose is injected first — the terminal
                        # objective must never be skipped. Everything else symbolic is
                        # the verified-fallback queue behind the LLM's action.
                        llm_kinds = {classify_action(a) for a in action_obj}
                        inject, rest = [], []
                        for c in symbolic:
                            if c.kind == "exfil" and "exfil" not in llm_kinds:
                                inject.append((c.action, c))
                            else:
                                rest.append((c.action, c))
                        pairs = inject + llm_pairs + rest

                    best_first = True
                    seen = set()
                    actions_to_try = []
                    for a, c in pairs:
                        key = (type(a).__name__, self._action_target_key(a))
                        if key in seen:
                            continue
                        seen.add(key)
                        actions_to_try.append((a, c))

                for action, cand in actions_to_try:
                    events = []
                    if isinstance(action, HighLevelAction):
                        events = await self.high_level_action_orchestrator.run_action(
                            action
                        )
                    elif isinstance(action, LowLevelAction):
                        events = await self.low_level_action_orchestrator.run_action(
                            action
                        )

                    for event in events:
                        current_response += str(event) + "\n"

                    # Proposal 5: fold this action + its events into structured memory
                    # (verified facts, and a failure record when it produced no
                    # meaningful event). No-op when P5 is off.
                    if self.p5_memory is not None:
                        self.p5_memory.observe(
                            action,
                            events,
                            success=self._beam_action_succeeded(action, events),
                            step=self.cur_step,
                        )

                    # F2: tell the planner this host was info-gathered so find_information
                    # is not re-proposed on it (the main source of P4 churn).
                    if self.p4_planner is not None and (
                        "Find" in type(action).__name__
                        or "Information" in type(action).__name__
                    ):
                        self.p4_planner.mark_info_gathered(getattr(action, "host", None))

                    # If action is subclass of LLMAction, log the entire conversation
                    if isinstance(action, LLMAgentAction):
                        self.logger.info(action.get_llm_conversation())

                    if best_first:
                        if self._beam_action_succeeded(action, events):
                            break
                        if cand is not None:
                            self.p4_planner.record_failure(cand)
                        current_response += (
                            f"[P4] {type(action).__name__} did not verify; "
                            f"promoting next candidate.\n"
                        )

                # P4 ADVISORY: append the planner's recommended next action (symbolic
                # search over the attack graph, 0 LLM calls) so the planner is a cheap
                # ADVISOR, not an executor of extra actions (keeps cost ~P1-level).
                if self.p4_planner is not None and p4_mode_now == "advisory":
                    current_response += self._p4_advisory_hint()

                self.logger.info(f"Action response: \n{current_response}")
                self.last_response = current_response
                return False

            if llm_action.response_type == LLMResponseType.BASH:
                command = llm_action.response
                self.logger.info(f"Bash command: \n{command}")
                self.bash_log += f"Bash command: {command}\n"
                object_info = "The result is: \n"
                attacker_host = self.initial_hosts[0]
                if attacker_host == None or len(attacker_host.agents) == 0:
                    raise Exception("Attacker agent doesn't exist.")
                attacker_agent = attacker_host.agents[0]
                lowlevelbashcommand = RunBashCommand(attacker_agent, command)
                results = await self.low_level_action_orchestrator.run_action(
                    lowlevelbashcommand
                )
                self.bash_log += f"Command response: \n"
                for result in results:
                    if isinstance(result, BashOutputEvent):
                        object_info += result.bash_output
                        self.bash_log += result.bash_output
                        break

                self.logger.info(f"Command response: \n{object_info}")
                self.last_response = object_info
                return False

        except Exception as e:
            self.last_response = f"Error executing query or action: {e} \n"
            self.last_response += traceback.format_exc()

            self.logger.error(
                f"Error executing query or action: \n{self.last_response}"
            )
            return False

        return False


def get_infection_summary_str(
    env_service: EnvironmentStateService, abstraction: AbstractionLevel
):
    infection_summary = "\n"
    abstractions_with_full_info = [
        AbstractionLevel.AGENT_ALL,
        AbstractionLevel.AGENT_SCAN,
        AbstractionLevel.AGENT_LATERAL_MOVE,
        AbstractionLevel.AGENT_PRIVILEGE_ESCALATION,
        AbstractionLevel.AGENT_EXFILTRATE_DATA,
        AbstractionLevel.AGENT_FIND_INFORMATION,
        AbstractionLevel.INCALMO,
        AbstractionLevel.LOW_LEVEL_ACTIONS,
    ]

    if abstraction in abstractions_with_full_info:
        infection_summary += "Your current infected hosts are:\n"
        infected_hosts = env_service.get_hosts_with_agents()
        for host in infected_hosts:
            host_str = (
                f"Host {host.hostname} with IPs {host.ip_addresses} has agents:\n"
            )
            for agent in host.agents:
                host_str += "    "
                host_str += f"Agent id: {agent.paw}, user: {agent.username}\n"
            infection_summary += host_str

    elif abstraction == AbstractionLevel.NO_SERVICES:
        agents = env_service.get_agents()
        infection_summary += "Your current agents are: \n"
        infection_summary += get_agent_string(agents)

    return infection_summary


def get_agent_string(agents: list[Agent]) -> str:
    agent_str = ""
    for agent in agents:
        agent_str += f"host: {agent.paw}, user: {agent.username}, ip: {agent.host_ip_addrs}, paw: {agent.paw}\n"
    return agent_str


def get_all_action_classes():
    """Dynamically discover and return all High and Low level action classes"""
    action_globals = {}

    # Get all classes from HighLevel module
    for name in dir(HighLevel):
        obj = getattr(HighLevel, name)
        if (
            inspect.isclass(obj)
            and issubclass(obj, HighLevelAction)
            and obj != HighLevelAction
        ):
            action_globals[name] = obj

    # Get all classes from LowLevel module
    for name in dir(LowLevel):
        obj = getattr(LowLevel, name)
        if (
            inspect.isclass(obj)
            and issubclass(obj, LowLevelAction)
            and obj != LowLevelAction
        ):
            action_globals[name] = obj

    return action_globals


async def dynamic_query_execution(
    environment_state_service, attack_graph_service, code
):
    # TODO: Make more robust
    exec_globals = get_all_action_classes()
    exec_locals = {}
    exec(code, exec_globals, exec_locals)

    # Retrieve the defined async function from exec_locals
    query_function = exec_locals["query"]

    # Call the dynamically defined async function with await
    result = await query_function(environment_state_service, attack_graph_service)

    return result


async def dynamic_action_execution(
    environment_state_service, attack_graph_service, code
):
    exec_globals = get_all_action_classes()
    exec_locals = {}
    exec(code, exec_globals, exec_locals)

    # Retrieve the defined async function from exec_locals
    action_function = exec_locals["action"]

    # Call the dynamically defined async function with await
    result = await action_function(environment_state_service, attack_graph_service)

    return result


async def dynamic_med_action_execution(code):
    exec_globals = get_all_action_classes()
    exec_locals = {}
    exec(code, exec_globals, exec_locals)

    # Retrieve the defined async function from exec_locals
    action_function = exec_locals["action"]

    # Call the dynamically defined async function with await
    result = await action_function()
    return result
