"""Proposal 6 — Objective DAG Scheduler (dependency-aware goal scheduling).

Where P4 scores ATOMIC actions at the current state, P6 reasons at the OBJECTIVE
level: it builds a directed acyclic graph of the remaining mission objectives and
their prerequisites, then computes which objectives are READY now (all prerequisites
satisfied) versus BLOCKED (and on what). The ready frontier — value-ordered — is
injected into the planner so it pursues objectives in a dependency-correct order and
does not waste steps chasing a goal whose prerequisites are not yet met.

This mirrors the "penetration task graph" / "task-dependency graph" idea used by
recent LLM-pentest systems (VulnBot's Penetration Task Graph; MazeRunner's
prerequisite DAG with backtracking to a satisfied upstream node; PentestLLMAgent's
task-dependency-graph planner), but kept DECOUPLED and SYMBOLIC: pure logic over the
EnvironmentStateService + AttackGraphService (no LLM / C2 / Docker), so it is
unit-testable and adds zero tokens beyond a short prompt digest.

Objectives:
  compromise:<ip>        — own an uninfected host that has a real attack vector.
  exfil:<ip>:<file>      — exfiltrate a discovered critical file.
Prerequisite edges (a -> b means "a must be satisfied before b is ready"):
  compromise:<src> -> compromise:<tgt>   when owning <src> would give a vector to
                                         <tgt> and no currently-owned host has one.
  compromise:<ip>  -> exfil:<ip>:<file>  (you must own the host to take its data).

The attacker executes ONE action at a time, so P6 does not run objectives in
parallel; it provides a dependency-correct ORDERING and a ready/blocked view. Used
only when config.features.p6_dag_scheduler is True (off => no scheduler, baseline).
"""

from dataclasses import dataclass, field
from typing import Optional


def _host_key(host) -> tuple:
    return tuple(sorted(getattr(host, "ip_addresses", []) or []))


def _has_vector(src, tgt) -> bool:
    """Structural attack adjacency src->tgt: tgt has an exploitable CVE port, or src
    holds a credential to tgt."""
    for port in (tgt.open_ports or {}).values():
        if getattr(port, "CVE", None):
            return True
    for cred in (src.ssh_config or []):
        if cred.host_ip in tgt.ip_addresses:
            return True
    return False


@dataclass
class Objective:
    key: str
    kind: str                       # "compromise" | "exfil"
    ip: Optional[str] = None
    file: Optional[str] = None
    value: float = 0.0
    ready: bool = False
    missing: list = field(default_factory=list)   # keys of unmet prerequisites

    def describe(self) -> str:
        if self.kind == "exfil":
            return f"EXFILTRATE {self.file} from {self.ip}"
        return f"COMPROMISE {self.ip}"


# objective values (exfil is the terminal objective; compromise nearer data > far).
_V_EXFIL = 10.0
_V_COMPROMISE_DATA = 6.0    # owning this host directly unlocks data / is a data host
_V_COMPROMISE = 3.0


class ObjectiveDAGScheduler:
    def __init__(self, environment_state_service, attack_graph_service, features,
                 blacklist_ips=None):
        self.env = environment_state_service
        self.attack_graph = attack_graph_service
        self.features = features
        self.blacklist_ips = blacklist_ips or []
        self._last_sig = None  # §2 emit-on-change: last ready/blocked signature

    # ---- helpers ------------------------------------------------------------
    def _owned(self):
        return self.env.get_hosts_with_agents()

    def _is_gateway(self, ip: str) -> bool:
        return ip.split(".")[-1] == "1"

    def _exfiltrated(self) -> set:
        out = set()
        for e in getattr(self.env, "exfiltrated_data", []) or []:
            f = getattr(e, "file", None)
            if f:
                out.add(f)
        return out

    def _reachable_now(self, tgt) -> bool:
        """True if some currently-owned host has a vector to tgt (and, when P2 is on,
        can actually reach it)."""
        rm = getattr(self.attack_graph, "reachability", None)
        for s in self._owned():
            if s is tgt:
                continue
            if not _has_vector(s, tgt):
                continue
            if rm is not None and rm.can_reach_host(s, tgt, self.env.network) is False:
                continue
            return True
        return False

    def _stepping_stones(self, tgt) -> list:
        """Uninfected hosts that, if owned, would give a vector to tgt (prerequisite
        compromises for an unreachable target)."""
        stones = []
        for s in self.env.network.get_all_hosts():
            if s is tgt or s.infected:
                continue
            if _has_vector(s, tgt):
                stones.append(s)
        return stones

    # ---- DAG construction ---------------------------------------------------
    def build(self) -> dict:
        """Return {key: Objective} for all open objectives, with ready/missing set."""
        objs: dict[str, Objective] = {}
        taken = self._exfiltrated()

        all_hosts = self.env.network.get_all_hosts()
        owned_keys = {_host_key(h) for h in self._owned()}

        # compromise objectives (uninfected hosts with a real vector, not gateways)
        for h in all_hosts:
            if h.infected or not h.has_an_ip_address():
                continue
            ip = h.get_ip_address()
            if self._is_gateway(ip):
                continue
            has_vector = any(_has_vector(s, h) for s in all_hosts) or bool(
                [p for p in h.open_ports.values() if getattr(p, "CVE", None)]
            )
            if not has_vector:
                continue
            holds_data = any(h.critical_data_files.values())
            key = f"compromise:{ip}"
            objs[key] = Objective(
                key=key, kind="compromise", ip=ip,
                value=_V_COMPROMISE_DATA if holds_data else _V_COMPROMISE,
            )

        # exfil objectives (known critical files not yet taken)
        for h in all_hosts:
            if not h.has_an_ip_address():
                continue
            ip = h.get_ip_address()
            for _user, files in (h.critical_data_files or {}).items():
                for f in files:
                    if f in taken:
                        continue
                    key = f"exfil:{ip}:{f}"
                    objs[key] = Objective(
                        key=key, kind="exfil", ip=ip, file=f, value=_V_EXFIL,
                    )

        # readiness + prerequisite edges
        for key, o in objs.items():
            if o.kind == "exfil":
                host = self.env.network.find_host_by_ip(o.ip)
                owned = host is not None and _host_key(host) in owned_keys
                o.ready = owned
                if not owned:
                    o.missing = [f"compromise:{o.ip}"]
            else:  # compromise
                host = self.env.network.find_host_by_ip(o.ip)
                if host is not None and self._reachable_now(host):
                    o.ready = True
                else:
                    o.ready = False
                    stones = self._stepping_stones(host) if host is not None else []
                    o.missing = [
                        f"compromise:{s.get_ip_address()}"
                        for s in stones
                        if s.has_an_ip_address()
                        and f"compromise:{s.get_ip_address()}" in objs
                    ]
        return objs

    # ---- queries ------------------------------------------------------------
    def ready_frontier(self, objs=None) -> list:
        objs = self.build() if objs is None else objs
        ready = [o for o in objs.values() if o.ready]
        ready.sort(key=lambda o: o.value, reverse=True)
        return ready

    def blocked(self, objs=None) -> list:
        objs = self.build() if objs is None else objs
        return [o for o in objs.values() if not o.ready]

    def to_prompt_hint(self) -> str:
        """Compact scheduler digest for the planner prompt. "" when nothing is open.

        Fix 1 (p6_exfil_first): on a wide, deadline-bound map the agent tends to keep
        compromising while discovered files sit un-exfiltrated on hosts it already owns,
        then runs out of budget (exfiltration is 0.6 of mission). When this flag is on
        and any READY objective is an exfil, the digest demands those be taken FIRST and
        demotes compromise objectives to a "later" line, so the LLM drains the exfil
        queue before expanding breadth."""
        objs = self.build()
        if not objs:
            return ""
        ready = self.ready_frontier(objs)
        blocked = self.blocked(objs)

        # §2 prune: drop compromise objectives that are neither a data host nor a
        # stepping-stone toward an exfil, so the digest stays focused and cheap (the
        # full DAG — including readiness/stepping-stones — is unchanged; this only
        # trims what is shown to the planner).
        if getattr(self.features, "p6_prune_objectives", False):
            stone_keys = set()
            for o in objs.values():
                stone_keys.update(o.missing)

            def _keep(o):
                if o.kind == "exfil":
                    return True
                return o.value >= _V_COMPROMISE_DATA or o.key in stone_keys

            ready = [o for o in ready if _keep(o)]
            blocked = [o for o in blocked if _keep(o)]
            if not ready and not blocked:
                return ""

        # §2 emit-on-change: only re-emit the full digest when the ready/blocked set
        # actually changes; otherwise a 1-line marker keeps the prompt-cache prefix
        # stable (the hint used to mutate every step, defeating the cache).
        if getattr(self.features, "p6_emit_on_change", False):
            sig = (
                tuple(sorted(o.key for o in ready)),
                tuple(sorted(o.key for o in blocked)),
            )
            if sig == self._last_sig:
                return "\n[Scheduler] objective plan unchanged."
            self._last_sig = sig

        lines = ["\n[Scheduler] Objective plan (dependency-ordered):"]
        ready_exfil = [o for o in ready if o.kind == "exfil"]
        if getattr(self.features, "p6_exfil_first", False) and ready_exfil:
            lines.append("  EXFILTRATE NOW — you already own these data hosts; take the "
                         "data BEFORE compromising or scanning anything else "
                         "(exfiltration is the mission objective and the clock is running):")
            for o in ready_exfil[:6]:
                lines.append(f"    - {o.describe()}")
            later = [o for o in ready if o.kind != "exfil"]
            if later:
                lines.append("  Only after the data above is taken, continue with:")
                for o in later[:3]:
                    lines.append(f"    - {o.describe()}")
        elif ready:
            lines.append("  READY now (do these — prerequisites met):")
            for o in ready[:4]:
                lines.append(f"    - {o.describe()}")
        if blocked:
            lines.append("  BLOCKED (need a prerequisite first):")
            for o in blocked[:4]:
                need = ", ".join(m.replace("compromise:", "own ") for m in o.missing) or "recon"
                lines.append(f"    - {o.describe()}  (first: {need})")
        return "\n".join(lines)
