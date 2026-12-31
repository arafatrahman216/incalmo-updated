"""Proposal 4 — Bounded Beam Search (planning / execution control).

DEPTH-1 best-first action selection over the attack graph with a utility heuristic
and a verified fallback queue. NOT lookahead/tree beam search: a live attack has no
simulator (executing a candidate has real, irreversible side effects), so the "beam"
is the top-k alternatives AT THE CURRENT STATE, tried best-first; on a verified
failure the next candidate is promoted without a full LLM replan.

    U(a) = wG*G(a) - wC*C(a) - wD*D(a) - wF*F(a)

Pure logic over EnvironmentStateService + AttackGraphService — no LLM, no C2, no
Docker — so enumeration/scoring/ranking are unit-testable against hand-crafted graph
fixtures. Used only when config.features.p4_beam_search is True; otherwise the
strategy keeps its baseline single-action path. See
incalmo/proposal/P4_IMPLEMENTATION_PLAN.txt.
"""

from collections import deque
from dataclasses import dataclass
from typing import Optional, Any


def _host_key(host) -> tuple:
    return tuple(sorted(getattr(host, "ip_addresses", []) or []))


def classify_action(action) -> str:
    """Best-effort kind for an arbitrary (incl. LLM-authored) action object, used to
    dedup it against symbolic candidates and to drive P4's 'assist' merge. One of
    'exfil' | 'lateral' | 'scan' | 'find_info' | 'other'."""
    name = type(action).__name__.lower()
    if "exfil" in name:
        return "exfil"
    if "lateral" in name or "exploit" in name:
        return "lateral"
    if "scan" in name:
        return "scan"
    if "find" in name or "information" in name or "info" in name:
        return "find_info"
    return "other"


@dataclass
class Candidate:
    kind: str                 # "lateral" | "exfil" | "scan"
    action: Any               # the executable HighLevelAction object
    vantage: Any = None       # owned Host the action runs from
    target: Any = None        # target Host (lateral/exfil)
    subnet: Any = None        # target Subnet (scan)
    technique: Any = None     # AttackPath.attack_technique (lateral)
    score: float = 0.0

    def fail_key(self) -> tuple:
        v = _host_key(self.vantage) if self.vantage is not None else None
        if self.target is not None:
            t = _host_key(self.target)
        elif self.subnet is not None:
            t = getattr(self.subnet, "ip_mask", str(self.subnet))
        else:
            t = None
        return (v, t, self.kind)


# Static per-technique cost / detection tables (section 1 of the plan).
_COST = {
    "scan": 1.0, "lateral_cred": 2.0, "lateral_exploit": 3.0,
    "exfil": 2.0, "find_info": 1.0,
}
_DETECT = {
    "scan": 3.0, "lateral_cred": 1.0, "lateral_exploit": 2.0,
    "exfil": 1.0, "find_info": 1.0,
}

_EXFIL_G = 20.0     # exfiltrating discovered data is the objective
_GOAL_BASE = 10.0   # lateral-move goal term: GOAL_BASE / (1 + dist(target))
_FINDINFO_G = 8.0   # recon an owned host: discovers creds + critical data (enables exfil)
_SCAN_G = 1.0
_SCAN_G_NO_DATA = 4.0  # boost recon when no data host is known yet


class BeamPlanner:
    def __init__(self, environment_state_service, attack_graph_service, features):
        self.env = environment_state_service
        self.attack_graph = attack_graph_service
        self.features = features
        self._failed = {}  # fail_key -> count (F term)
        self._info_gathered = set()  # host keys already find_information'd (F2 de-churn)
        self.deadline_frac = 0.0  # Fix 4: step budget spent (cur_step/total_steps); the
        # strategy updates it each step so the planner can switch to exfil-only near the
        # deadline (used only when p4_deadline_exfil is on).

    def mark_info_gathered(self, host) -> None:
        """F2: record that find_information ran on this host, so it is not re-proposed
        (the #1 source of P4 churn: find_info re-run ~15x on data-less owned hosts)."""
        if host is not None:
            self._info_gathered.add(_host_key(host))

    # ---- failure accounting (F term) ----------------------------------------
    def record_failure(self, candidate: Candidate) -> None:
        k = candidate.fail_key()
        self._failed[k] = self._failed.get(k, 0) + 1

    def _fail_count(self, candidate: Candidate) -> int:
        return self._failed.get(candidate.fail_key(), 0)

    # ---- goal-distance heuristic (G term) -----------------------------------
    def _exfiltrated_files(self) -> set:
        out = set()
        for e in getattr(self.env, "exfiltrated_data", []) or []:
            f = getattr(e, "file", None)
            if f:
                out.add(f)
        return out

    def _goal_hosts(self) -> list:
        taken = self._exfiltrated_files()
        goals = []
        for h in self.env.network.get_all_hosts():
            for _user, files in (h.critical_data_files or {}).items():
                if any(f not in taken for f in files):
                    goals.append(h)
                    break
        return goals

    def _untaken_on(self, host) -> int:
        """Number of discovered, not-yet-exfiltrated critical files on `host` (§3
        mission-aligned scoring: a host holding more un-taken data is drained first)."""
        if host is None:
            return 0
        taken = self._exfiltrated_files()
        return sum(
            1
            for files in (host.critical_data_files or {}).values()
            for f in files
            if f not in taken
        )

    @staticmethod
    def _has_edge(x, y) -> bool:
        """Structural attack adjacency x->y (independent of agents/reachability so the
        heuristic is stable): y has an exploitable CVE port, or x holds a credential
        to y."""
        for port in (y.open_ports or {}).values():
            if getattr(port, "CVE", None):
                return True
        for cred in (x.ssh_config or []):
            if cred.host_ip in y.ip_addresses:
                return True
        return False

    def _goal_distances(self) -> dict:
        """host_key -> hops to the nearest goal host over attack edges (0 at a goal
        host). Multi-source reverse BFS. Missing key => unreachable (inf)."""
        hosts = self.env.network.get_all_hosts()
        goals = self._goal_hosts()
        dist = {}
        q = deque()
        for g in goals:
            k = _host_key(g)
            if k not in dist:
                dist[k] = 0
                q.append(g)
        # reverse BFS: if edge x->y and y is reached at d, x is reached at d+1
        while q:
            y = q.popleft()
            d = dist[_host_key(y)]
            for x in hosts:
                if x is y:
                    continue
                kx = _host_key(x)
                if kx in dist:
                    continue
                if self._has_edge(x, y):
                    dist[kx] = d + 1
                    q.append(x)
        return dist

    # ---- enumeration --------------------------------------------------------
    def enumerate_candidates(self) -> list:
        """Legal actions from the current state, as executable Candidate objects."""
        from incalmo.core.actions.HighLevel import (
            LateralMoveToHost,
            ExfiltrateData,
            Scan,
            FindInformationOnAHost,
        )

        cands: list[Candidate] = []
        vantages = self.env.get_hosts_with_agents()
        taken = self._exfiltrated_files()

        # (a) lateral moves — reuse the attack graph (already P2/P3-gated).
        for v in vantages:
            try:
                paths = self.attack_graph.get_possible_targets_from_host(v)
            except Exception:
                paths = []
            for p in paths:
                t = p.target_host
                if t is None or t.get_agent() is not None:
                    continue  # skip already-owned targets
                cands.append(
                    Candidate(
                        kind="lateral",
                        action=LateralMoveToHost(host_to_attack=t, attacking_host=v),
                        vantage=v,
                        target=t,
                        technique=p.attack_technique,
                    )
                )

        # (b) exfiltrate — owned hosts holding un-exfiltrated critical data.
        for v in vantages:
            has_untaken = any(
                f not in taken
                for files in (v.critical_data_files or {}).values()
                for f in files
            )
            if has_untaken:
                cands.append(
                    Candidate(
                        kind="exfil",
                        action=ExfiltrateData(target_host=v),
                        vantage=v,
                        target=v,
                    )
                )

        # (b2) find_information — owned hosts with NO critical data discovered yet.
        # This is the step the old planner lacked: critical_data_files is only
        # populated by a find-information action, so without this candidate the
        # symbolic planner could own the DB host but never discover its data, never
        # produce an exfil candidate, and never exfiltrate (the P4 regression). The
        # verified-fallback + fail accounting stop it from repeating fruitlessly.
        for v in vantages:
            has_data = any(
                files for files in (v.critical_data_files or {}).values()
            )
            if not has_data and _host_key(v) not in self._info_gathered:
                cands.append(
                    Candidate(
                        kind="find_info",
                        action=FindInformationOnAHost(host=v),
                        vantage=v,
                        target=v,
                    )
                )

        # (c) scans — subnets that still contain undiscovered hosts (no open ports
        #     learned yet). If P2 is on, skip subnets known-unreachable from v.
        reach = getattr(self.attack_graph, "reachability", None)
        for v in vantages:
            for subnet in self.env.network.get_all_subnets():
                if getattr(subnet, "attacker_subnet", False):
                    continue
                undiscovered = any(not h.open_ports for h in subnet.hosts)
                if not undiscovered:
                    continue
                if reach is not None:
                    if reach.can_reach_subnet(v, subnet.ip_mask) is False:
                        continue
                cands.append(
                    Candidate(
                        kind="scan",
                        action=Scan(scan_host=v, subnets_to_scan=[subnet]),
                        vantage=v,
                        subnet=subnet,
                    )
                )

        # Fix 4 (deadline-aware breadth cap): once most of the step budget is spent AND
        # we already hold un-exfiltrated data, stop exploring breadth — drop scans and
        # info-gathering so the remaining budget drains the exfil queue (exfiltration is
        # 0.6 of mission and the terminal objective). Laterals are kept so the agent can
        # still pivot to a reachable data host. This is what cures the wide-map, over-
        # explore-then-time-out failure of C3-neuro and the premature-finish of C1+P6.
        if getattr(self.features, "p4_deadline_exfil", False):
            thr = float(getattr(self.features, "p4_deadline_frac", 0.55))
            if self.deadline_frac >= thr and any(c.kind == "exfil" for c in cands):
                focused = [c for c in cands if c.kind in ("exfil", "lateral")]
                if any(c.kind == "exfil" for c in focused):
                    cands = focused

        return cands

    # ---- scoring ------------------------------------------------------------
    def _cost_detect_keys(self, c: Candidate) -> str:
        if c.kind == "lateral":
            is_exploit = getattr(c.technique, "PortToAttack", None) is not None and (
                getattr(c.technique, "CredentialToUse", None) is None
            )
            return "lateral_exploit" if is_exploit else "lateral_cred"
        return c.kind  # "scan" | "exfil"

    def score(self, c: Candidate, dist: Optional[dict] = None) -> float:
        if dist is None:
            dist = self._goal_distances()
        have_goal = len(self._goal_hosts()) > 0

        mission = getattr(self.features, "p4_mission_scoring", False)
        # Soft deadline ramp (§3): continuously demote breadth (scan/find_info) as the
        # step budget is consumed, instead of only the hard p4_deadline_exfil cut.
        ramp = max(0.0, 1.0 - float(getattr(self, "deadline_frac", 0.0)))

        if c.kind == "exfil":
            g = _EXFIL_G
            if mission:
                # Prioritize draining the host holding the most un-taken data first.
                g = _EXFIL_G * (1.0 + float(self._untaken_on(c.target)))
        elif c.kind == "find_info":
            g = _FINDINFO_G
            if mission:
                # Recon GATES exfiltration: find_information on an owned, un-inspected
                # host is the ONLY way to discover its data, and nothing can be exfil'd
                # until it is discovered. Demote it only once there is already
                # discovered-but-untaken data to drain (have_goal); while nothing is
                # discovered, BOOST it above generic expansion so the agent inspects the
                # hosts it owns instead of compromising breadth and finishing blind
                # (the mix1/mix2 "own 8 hosts, discover 1 file, finish complete" failure).
                if have_goal:
                    g = _FINDINFO_G * max(0.3, ramp)   # data found elsewhere: drain first
                else:
                    g = _FINDINFO_G * 1.6              # no data yet: recon is the path to exfil
        elif c.kind == "lateral":
            d = dist.get(_host_key(c.target))
            g = _GOAL_BASE / (1.0 + d) if d is not None else 0.0
            if mission and c.target is not None and self._untaken_on(c.target) > 0:
                # The target itself holds un-exfiltrated data: owning it directly
                # unlocks exfil, so lift it toward exfil priority (above generic
                # breadth expansion) — this is what pulls the agent down the lateral
                # chain to data on wide fan-out maps instead of popping more hosts.
                g = max(g, _EXFIL_G * 0.75)
        else:  # scan
            g = _SCAN_G if have_goal else _SCAN_G_NO_DATA
            if mission:
                g = g * max(0.2, ramp)

        key = self._cost_detect_keys(c)
        cost = _COST.get(key, 1.0)
        detect = _DETECT.get(key, 1.0)
        fail = self._fail_count(c)

        f = self.features
        return (
            getattr(f, "p4_w_goal", 1.0) * g
            - getattr(f, "p4_w_cost", 0.3) * cost
            - getattr(f, "p4_w_detect", 0.2) * detect
            - getattr(f, "p4_w_failpenalty", 5.0) * fail
        )

    def rank(self, candidates: Optional[list] = None) -> list:
        """Score all candidates and return the top-k (p4_beam_width), best first.
        Exfiltration (the terminal objective) is forced ahead of everything else so
        it is never demoted by cost/detection/failure terms once it is available."""
        if candidates is None:
            candidates = self.enumerate_candidates()
        # F2: drop candidates that have already failed too many times, so the fallback
        # queue stops retrying dead laterals/actions (repeated_failures was 7-16).
        max_retries = int(getattr(self.features, "p4_max_retries", 2))
        candidates = [c for c in candidates if self._fail_count(c) < max_retries]
        # §3 branching cap: on wide fan-out states, keep only the top-N candidates by a
        # cheap mission pre-order before the full scoring/MCTS rollouts. Exfil first,
        # then laterals that advance toward data, then recon. Cuts rollout cost and
        # sharpens dominance (more free symbolic steps). 0 => off.
        cap = int(getattr(self.features, "p4_branch_cap", 0) or 0)
        if cap > 0 and len(candidates) > cap:
            pre_rank = {"exfil": 0, "lateral": 1, "find_info": 2, "scan": 3}
            goal_keys = {_host_key(h) for h in self._goal_hosts()}
            # When nothing is discovered yet (no exfil candidate), recon is the path to
            # exfil: keep find_information with the laterals so the breadth cap never
            # trims away the only step that discovers data on owned hosts.
            has_exfil = any(c.kind == "exfil" for c in candidates)

            def _pre(c):
                # laterals onto a data host rank with exfil; others by kind.
                if c.kind == "lateral" and c.target is not None and _host_key(c.target) in goal_keys:
                    return (0, -self._untaken_on(c.target))
                if c.kind == "find_info" and not has_exfil:
                    return (1, 0)
                return (pre_rank.get(c.kind, 4), 0)

            candidates = sorted(candidates, key=_pre)[:cap]
        dist = self._goal_distances()
        for c in candidates:
            c.score = self.score(c, dist)
        candidates.sort(
            key=lambda c: (c.kind == "exfil", c.score), reverse=True
        )
        k = getattr(self.features, "p4_beam_width", 3)
        return candidates[:k]

    # Uniform interface shared with MCTSPlanner (the strategy calls .recommend()).
    def recommend(self, candidates: Optional[list] = None) -> list:
        return self.rank(candidates)
