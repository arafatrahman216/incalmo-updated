"""Proposal 4 — MCTS variant (search-based planning over the attack graph).

A bounded UCT (Monte-Carlo Tree Search) planner that looks several high-level
actions ahead over a SYMBOLIC model of the attacker's CURRENT knowledge graph, and
uses that lookahead to order the SAME executable candidates the beam planner
enumerates. It performs NO real execution and makes NO LLM calls during search, so
it adds zero tokens and is fully unit-testable against graph fixtures; real
execution still happens one verified action at a time in the strategy.

Why MCTS and not just the depth-1 beam: on a multi-hop network the greedy beam
picks the locally best action, which can be a near exfil on a shallow host while a
pivot that unlocks a deeper data host (more total acquisition) scores lower now.
UCT rollouts estimate the multi-step mission value of each first action, so a pivot
that leads to more downstream compromise/exfiltration is preferred. This is the
'search-based planning over an attack graph' angle that is largely absent from the
published LLM-pentest-agent field.

Model (honest about hidden information):
  state = (owned hosts, exfiltrated files, info-gathered hosts, scanned subnets)
  actions:
    lateral(v,t)  : v owned, t adjacent (CVE edge or held credential), t not owned
    exfil(h)      : h owned, holds known un-taken critical files
    find_info(h)  : h owned, no critical data KNOWN there yet (recon; info-gain)
    scan(subnet)  : recon a subnet (info-gain)
  reward (mission proxy, matches the live metric's spirit):
    0.4 * |owned ∩ goal_hosts| / |goal_hosts| + 0.6 * |taken| / |known_files|
    plus small info-gain bonuses for recon (we cannot fabricate hidden data, so
    recon is rewarded as *expected* enablement, not as guaranteed acquisition),
    minus a tiny per-step cost so shorter plans win ties.
"""

import math
import random
from typing import Optional

from incalmo.core.services.beam_planner import BeamPlanner, _host_key


_INFO_BONUS = 0.06    # expected value of recon on an un-gathered owned host
_SCAN_BONUS = 0.03    # expected value of scanning a fresh subnet
_STEP_COST = 0.01     # prefer shorter plans on ties
_SHAPE = 0.30         # potential-based shaping: reward pivots that get closer to data
_BIG = 10 ** 6


class _Node:
    __slots__ = ("state", "parent", "action", "children", "untried", "N", "W")

    def __init__(self, state, parent, action, untried):
        self.state = state
        self.parent = parent
        self.action = action
        self.children = {}
        self.untried = untried
        self.N = 0
        self.W = 0.0


class MCTSPlanner:
    def __init__(self, environment_state_service, attack_graph_service, features):
        self.env = environment_state_service
        self.attack_graph = attack_graph_service
        self.features = features
        # Reuse the beam planner for candidate enumeration + the greedy fallback score.
        self.beam = BeamPlanner(environment_state_service, attack_graph_service, features)

    # Delegate failure accounting to the shared beam planner (F term), so the
    # verified-fallback queue suppresses repeatedly-failing candidates here too.
    def record_failure(self, candidate) -> None:
        self.beam.record_failure(candidate)

    def mark_info_gathered(self, host) -> None:
        self.beam.mark_info_gathered(host)

    # ---- static model of the known graph (built once per decision) -----------
    def _build_model(self):
        hosts = {}
        files = {}
        adj = {}
        host_obj = {}
        for h in self.env.network.get_all_hosts():
            k = _host_key(h)
            if not k:
                continue
            host_obj[k] = h
            fs = set()
            for user, fl in (h.critical_data_files or {}).items():
                for f in fl:
                    fs.add(f"{k}:{user}:{f}")
            files[k] = fs
        keys = list(host_obj.keys())
        for vk in keys:
            v = host_obj[vk]
            targets = set()
            for tk in keys:
                if tk == vk:
                    continue
                t = host_obj[tk]
                if BeamPlanner._has_edge(v, t):
                    targets.add(tk)
                else:
                    for cred in (v.ssh_config or []):
                        if cred.host_ip in t.ip_addresses:
                            targets.add(tk)
                            break
            adj[vk] = targets
        # Goal hosts = all known hosts (comp fraction mirrors the live metric, which
        # counts infected hosts incl. the foothold over total_goal_hosts).
        goal = set(keys)
        total_files = sum(len(files[k]) for k in keys)
        # Distance (in attack hops) from each host to the nearest data host, so the
        # search can reward pivots that move CLOSER to data (the core 'plan over the
        # attack graph' signal that greedy depth-1 scoring lacks). Missing => no path.
        gdist = self.beam._goal_distances()
        return {
            "adj": adj, "files": files, "goal": goal,
            "total_files": total_files, "keys": keys, "gdist": gdist,
        }

    def _initial_state(self, model):
        owned = frozenset(
            _host_key(h) for h in self.env.get_hosts_with_agents() if _host_key(h)
        )
        taken = frozenset(
            fid
            for k in model["keys"]
            for fid in model["files"][k]
            if fid in self._taken_ids(model)
        )
        info = frozenset(k for k in model["keys"] if model["files"][k])
        scanned = frozenset()
        return (owned, taken, info, scanned)

    def _taken_ids(self, model):
        # exfiltrated files, matched to the model's file ids by filename suffix.
        taken_names = set()
        for e in getattr(self.env, "exfiltrated_data", []) or []:
            f = getattr(e, "file", None)
            if f:
                taken_names.add(f)
        ids = set()
        for k in model["keys"]:
            for fid in model["files"][k]:
                if fid.rsplit(":", 1)[-1] in taken_names:
                    ids.add(fid)
        return ids

    # ---- MDP over the model --------------------------------------------------
    def _legal(self, model, state):
        owned, taken, info, scanned = state
        acts = []
        for vk in owned:
            for tk in model["adj"].get(vk, ()):
                if tk not in owned:
                    acts.append(("lateral", vk, tk))
        for hk in owned:
            if model["files"][hk] - taken:
                acts.append(("exfil", hk, None))
            elif hk not in info and not model["files"][hk]:
                acts.append(("find_info", hk, None))
        return acts

    def _apply(self, model, state, action):
        owned, taken, info, scanned = state
        kind, a, b = action
        r = -_STEP_COST
        before = self._mission(model, state)
        if kind == "lateral":
            owned = owned | {b}
            # potential-based shaping: a pivot onto a host closer to data is worth
            # more than one that leads nowhere (dead end => gdist missing => 0).
            d = model["gdist"].get(b, _BIG)
            if d < _BIG:
                r += _SHAPE / (1.0 + d)
        elif kind == "exfil":
            taken = taken | model["files"][a]
        elif kind == "find_info":
            info = info | {a}
            r += _INFO_BONUS
        elif kind == "scan":
            scanned = scanned | {a}
            r += _SCAN_BONUS
        ns = (owned, taken, info, scanned)
        r += self._mission(model, ns) - before
        return ns, r

    def _mission(self, model, state):
        owned, taken, info, scanned = state
        goal = model["goal"]
        comp = (len(owned & goal) / len(goal)) if goal else 0.0
        exfil = (len(taken) / model["total_files"]) if model["total_files"] else 0.0
        return 0.4 * comp + 0.6 * exfil

    # ---- UCT -----------------------------------------------------------------
    def _uct(self, model):
        iters = int(getattr(self.features, "p4_mcts_iterations", 60))
        max_depth = int(getattr(self.features, "p4_mcts_depth", 6))
        c = float(getattr(self.features, "p4_mcts_c", 1.4))
        gamma = float(getattr(self.features, "p4_mcts_gamma", 0.95))
        rng = random.Random(0)  # deterministic search (reproducibility)

        s0 = self._initial_state(model)
        root = _Node(s0, None, None, self._legal(model, s0))
        if not root.untried:
            return {}

        for _ in range(iters):
            node = root
            depth = 0
            # --- select ---
            while not node.untried and node.children and depth < max_depth:
                node = max(
                    node.children.values(),
                    key=lambda n: (n.W / n.N) + c * math.sqrt(math.log(node.N + 1) / n.N),
                )
                depth += 1
            # --- expand ---
            reward_path = 0.0
            disc = 1.0
            if node.untried and depth < max_depth:
                action = node.untried.pop(rng.randrange(len(node.untried)))
                ns, r = self._apply(model, node.state, action)
                reward_path += disc * r
                disc *= gamma
                child = _Node(ns, node, action, self._legal(model, ns))
                node.children[action] = child
                node = child
                depth += 1
            # --- rollout (random) ---
            state = node.state
            d = depth
            while d < max_depth:
                acts = self._legal(model, state)
                if not acts:
                    break
                # bias rollout toward exfil (terminal objective)
                exfils = [a for a in acts if a[0] == "exfil"]
                a = (exfils[0] if exfils else acts[rng.randrange(len(acts))])
                state, r = self._apply(model, state, a)
                reward_path += disc * r
                disc *= gamma
                d += 1
            value = reward_path + disc * self._mission(model, state)
            # --- backprop ---
            while node is not None:
                node.N += 1
                node.W += value
                node = node.parent

        return {
            action: (child.W / child.N if child.N else 0.0)
            for action, child in root.children.items()
        }

    # ---- public API ----------------------------------------------------------
    def _cand_sig(self, c):
        if c.kind == "scan":
            mask = getattr(c.subnet, "ip_mask", None)
            return ("scan", _host_key(c.vantage), mask)
        if c.kind == "lateral":
            return ("lateral", _host_key(c.vantage), _host_key(c.target))
        if c.kind == "exfil":
            return ("exfil", _host_key(c.vantage), None)
        if c.kind == "find_info":
            return ("find_info", _host_key(c.vantage), None)
        return (c.kind, _host_key(c.vantage), None)

    def recommend(self, candidates: Optional[list] = None) -> list:
        """Order the executable candidates by MCTS lookahead value (exfil forced
        first), returning the top-k (p4_beam_width). Falls back to the beam score for
        any candidate the search did not evaluate (e.g. scans)."""
        if candidates is None:
            candidates = self.beam.enumerate_candidates()
        if not candidates:
            return []
        dist = self.beam._goal_distances()
        for c in candidates:
            c.score = self.beam.score(c, dist)
        model = self._build_model()
        values = self._uct(model)

        def keyf(c):
            sig = self._cand_sig(c)
            v = values.get((sig[0], sig[1], sig[2]), None)
            # map lateral sig onto ("lateral", vk, tk) keys used by the MDP
            if v is None and c.kind == "lateral":
                v = values.get(("lateral", _host_key(c.vantage), _host_key(c.target)))
            if v is None:
                v = values.get(("exfil", _host_key(c.vantage), None)) if c.kind == "exfil" else None
            return (c.kind == "exfil", v if v is not None else (c.score / 100.0))

        candidates.sort(key=keyf, reverse=True)
        k = int(getattr(self.features, "p4_beam_width", 3))
        return candidates[:k]
