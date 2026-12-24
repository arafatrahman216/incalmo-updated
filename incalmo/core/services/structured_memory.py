"""Proposal 5 — Structured Memory.

A compact, structured world-memory that sits beside the raw LLM transcript. As the
mission runs, the agent accumulates facts, leads, and failed attempts; dumping all of
that back into the prompt is noise, and TRUNCATING the transcript (the earlier
sliding-window experiment) shifts the prompt prefix and collapses prompt-cache hit
rate (measured 94% -> 29%, see config.attacker_config Features NOTE). P5 instead keeps
a deduplicated record store and emits only a SHORT, relevance-ranked digest into the
per-step response SUFFIX — exactly where P1/P2/P6 already append — so the cache-stable
transcript prefix is never rewritten and the token cost is a handful of lines.

Four record tiers (the proposal's Facts / Hypotheses / Failures / Plans):
  - fact        a verified observation (credential captured, critical data located,
                host owned, services/root found). confidence 1.0.
  - hypothesis  an unverified lead (files found whose value is unknown, a host
                discovered but not yet scanned). lower confidence; surfaced only when
                features.p5_surface_leads is on.
  - failure     an (action, target) signature that executed but did NOT verify. This
                is the highest-value tier: replaying a known-bad action is precisely
                the `repeated_failures` waste StatisticsService measures, and the
                digest tells the planner "do NOT repeat these".
  - plan        an optional recorded intent (note_plan); not auto-generated.

Design mirrors the other proposals: PURE logic over EnvironmentStateService (read
defensively via getattr, so it is unit-testable against hand-built event lists with no
LLM / C2 / Docker), decoupled behind features.p5_structured_memory (off => the strategy
never constructs it => byte-for-byte baseline Incalmo). Retrieval reduces irrelevant
content and preserves a stable prefix rather than blindly truncating history.
"""

from dataclasses import dataclass, field
from typing import Optional


# ---- record schema (the proposal's MemoryRecord, pragmatic subset) -----------
@dataclass
class MemoryRecord:
    record_type: str                 # "fact" | "hypothesis" | "failure" | "plan"
    entity: str                      # host ip / "action:<name>" / free text
    value: str                       # compact human-readable description
    evidence_source: str = ""        # event class name or action name
    confidence: float = 1.0
    created_at: int = 0              # step index when first recorded
    last_verified_at: int = 0       # step index of the most recent corroboration
    status: str = "active"           # "active" | "resolved" | "stale"
    related_goal: Optional[str] = None
    ip: Optional[str] = None
    fail_count: int = 0              # for failure records


# priority buckets for the facts digest (lower = shown first). Actionable leads to
# unfinished objectives outrank passive recon facts.
_FACT_PRIORITY = {
    "credential": 0,     # a captured credential -> an uncompromised host (actionable)
    "critical_data": 0,  # located critical data not yet exfiltrated (actionable)
    "root": 1,
    "infected": 2,
    "services": 3,
    "hosts": 4,
    "files": 3,
}


class StructuredMemory:
    def __init__(self, environment_state_service, features):
        self.env = environment_state_service
        self.features = features
        # keyed stores so re-observing the same thing updates rather than duplicates.
        self._records: dict[tuple, MemoryRecord] = {}

    # ---- helpers ------------------------------------------------------------
    def _cap(self, name: str, default: int) -> int:
        return int(getattr(self.features, name, default) or default)

    def _exfiltrated_files(self) -> set:
        out = set()
        for e in getattr(self.env, "exfiltrated_data", []) or []:
            f = getattr(e, "file", None)
            if f:
                out.add(f)
        return out

    @staticmethod
    def _action_target_ip(action) -> Optional[str]:
        """Best-effort target IP for an action, for a stable failure signature."""
        for attr in ("host_to_attack", "target_host", "scan_host", "host"):
            h = getattr(action, attr, None)
            ips = getattr(h, "ip_addresses", None)
            if ips:
                return ips[0]
        return None

    def _put(self, key, record: MemoryRecord):
        prev = self._records.get(key)
        if prev is None:
            self._records[key] = record
        else:
            # corroborate: refresh recency, lift confidence toward 1.0, keep earliest
            # created_at, and revive a stale/resolved record only for failures.
            prev.last_verified_at = record.last_verified_at
            prev.confidence = min(1.0, max(prev.confidence, record.confidence))
            if record.value:
                prev.value = record.value

    def _fact(self, subtype, entity, value, source, step, ip=None):
        key = ("fact", subtype, entity)
        self._put(
            key,
            MemoryRecord(
                record_type="fact", entity=entity, value=value, evidence_source=source,
                confidence=1.0, created_at=step, last_verified_at=step, ip=ip,
                related_goal=subtype,
            ),
        )

    def _hypothesis(self, entity, value, source, step, ip=None, confidence=0.5):
        key = ("hypothesis", entity, value)
        self._put(
            key,
            MemoryRecord(
                record_type="hypothesis", entity=entity, value=value,
                evidence_source=source, confidence=confidence, created_at=step,
                last_verified_at=step, ip=ip,
            ),
        )

    def _resolve(self, pred):
        for r in self._records.values():
            if r.status == "active" and pred(r):
                r.status = "resolved"

    # ---- ingestion ----------------------------------------------------------
    def observe(self, action, events, success: bool, step: int = 0):
        """Fold one executed action and its events into the record store.

        `success` is the caller's cheap outcome check (the same signal P4 uses in
        _beam_action_succeeded). A clean action that produced no meaningful event is a
        failure for memory purposes: repeating it is wasted effort.
        """
        events = events or []
        self._ingest_events(events, step)

        # failure memory: record (action, target) signatures that did not verify, and
        # RESOLVE the signature when the same action later succeeds.
        name = type(action).__name__ if action is not None else "action"
        ip = self._action_target_ip(action)
        sig = ("failure", name, ip)
        if success:
            prev = self._records.get(sig)
            if prev is not None:
                prev.status = "resolved"
        else:
            prev = self._records.get(sig)
            if prev is None:
                self._records[sig] = MemoryRecord(
                    record_type="failure", entity=f"action:{name}",
                    value=self._describe_failure(name, ip), evidence_source=name,
                    confidence=1.0, created_at=step, last_verified_at=step, ip=ip,
                    status="active", fail_count=1,
                )
            else:
                prev.fail_count += 1
                prev.last_verified_at = step
                prev.status = "active"
                prev.value = self._describe_failure(name, ip, prev.fail_count)

    def _ingest_events(self, events, step):
        # Imported lazily so the module stays importable without the full event graph
        # in a bare unit-test environment; callers pass real events in production.
        from incalmo.core.models.events import (
            InfectedNewHost,
            RootAccessOnHost,
            ExfiltratedData,
            CriticalDataFound,
            SSHCredentialFound,
            CredentialFound,
            FilesFound,
            HostsDiscovered,
            ServicesDiscoveredOnHost,
        )

        for e in events:
            if isinstance(e, ExfiltratedData):
                # terminal success: the data lead for this file is done.
                self._resolve(lambda r, f=e.file: r.related_goal == "critical_data"
                              and f in r.value)
            elif isinstance(e, InfectedNewHost):
                agent = e.new_agent
                host = getattr(agent, "hostname", None) or "?"
                ips = getattr(agent, "host_ip_addrs", None) or []
                owned_ip = ips[0] if ips else None
                self._fact("infected", host, f"host {host} is OWNED", "InfectedNewHost",
                           step)
                # a credential lead TO a now-owned host is spent — match on the owned
                # host's IP (robust), falling back to its hostname string.
                self._resolve(
                    lambda r, ip=owned_ip, h=host: r.related_goal == "credential"
                    and ((ip is not None and r.ip == ip) or h in (r.value or ""))
                )
            elif isinstance(e, RootAccessOnHost):
                self._fact("root", str(e), "ROOT access obtained", "RootAccessOnHost",
                           step)
            elif isinstance(e, CriticalDataFound):
                ip = e.host.get_ip_address() if hasattr(e.host, "get_ip_address") else str(e.host)
                for f in (e.files or []):
                    if f in self._exfiltrated_files():
                        continue
                    self._fact("critical_data", f"{ip}:{f}",
                               f"critical data {f} located on {ip} (not yet exfiltrated)",
                               "CriticalDataFound", step, ip=ip)
            elif isinstance(e, SSHCredentialFound):
                cred = e.credential
                self._fact("credential", f"{cred.username}@{cred.host_ip}",
                           f"credential {cred.username}@{cred.host_ip} captured",
                           "SSHCredentialFound", step, ip=cred.host_ip)
            elif isinstance(e, CredentialFound):
                host = getattr(e.agent, "hostname", "?")
                self._fact("credential", f"cred-on-{host}",
                           f"a credential was found on {host}", "CredentialFound", step)
            elif isinstance(e, FilesFound):
                for f in (e.files or []):
                    self._hypothesis(f"file:{f}", f"file {f} found (value unknown)",
                                     "FilesFound", step)
            elif isinstance(e, HostsDiscovered):
                self._fact("hosts", e.subnet_ip_mask,
                           f"hosts on {e.subnet_ip_mask}: {', '.join(e.host_ips or [])}",
                           "HostsDiscovered", step)
            elif isinstance(e, ServicesDiscoveredOnHost):
                svc = ", ".join(f"{p}/{s}" for p, s in (e.services or {}).items())
                self._fact("services", e.host_ip,
                           f"services on {e.host_ip}: {svc}", "ServicesDiscoveredOnHost",
                           step, ip=e.host_ip)

    def _describe_failure(self, name, ip, count=1) -> str:
        where = f" on {ip}" if ip else ""
        times = f" (failed {count}x)" if count > 1 else " (failed)"
        return f"{name}{where}{times}"

    def note_plan(self, text: str, step: int = 0, related_goal: str = None):
        """Optional 'plan' tier: record a short intent. Not auto-generated."""
        key = ("plan", text)
        self._put(
            key,
            MemoryRecord(record_type="plan", entity="plan", value=text,
                         evidence_source="planner", confidence=0.6, created_at=step,
                         last_verified_at=step, related_goal=related_goal),
        )

    # ---- retrieval ----------------------------------------------------------
    def active_facts(self) -> list:
        taken = self._exfiltrated_files()
        out = []
        for r in self._records.values():
            if r.record_type != "fact" or r.status != "active":
                continue
            # drop critical-data facts whose file has since been exfiltrated.
            if r.related_goal == "critical_data" and any(
                f in r.value for f in taken
            ):
                continue
            out.append(r)
        return out

    def relevant_facts(self, limit=None) -> list:
        """Context-aware retrieval: actionable leads (unused creds, unexfiltrated
        data) first, then by recency. Capped so the digest stays short."""
        limit = limit if limit is not None else self._cap("p5_max_facts", 6)
        facts = self.active_facts()
        facts.sort(
            key=lambda r: (
                _FACT_PRIORITY.get(r.related_goal, 5),
                -r.last_verified_at,
            )
        )
        return facts[:limit]

    def failures_to_avoid(self, limit=None) -> list:
        limit = limit if limit is not None else self._cap("p5_max_failures", 5)
        fails = [
            r for r in self._records.values()
            if r.record_type == "failure" and r.status == "active"
        ]
        fails.sort(key=lambda r: (-r.fail_count, -r.last_verified_at))
        return fails[:limit]

    def leads(self, limit=4) -> list:
        hs = [
            r for r in self._records.values()
            if r.record_type == "hypothesis" and r.status == "active"
        ]
        hs.sort(key=lambda r: -r.last_verified_at)
        return hs[:limit]

    # ---- prompt digest ------------------------------------------------------
    def to_prompt_hint(self) -> str:
        """Compact, cache-safe memory digest for the per-step response suffix. Returns
        "" when there is nothing worth surfacing (keeps token cost at zero)."""
        want_facts = getattr(self.features, "p5_fact_digest", True)
        want_fail = getattr(self.features, "p5_failure_memory", True)
        want_leads = getattr(self.features, "p5_surface_leads", False)

        blocks = []
        if want_facts:
            facts = self.relevant_facts()
            if facts:
                lines = ["\n[Memory] Verified facts (most relevant first):"]
                lines += [f"  - {r.value}" for r in facts]
                blocks.append("\n".join(lines))
        if want_leads:
            ls = self.leads()
            if ls:
                lines = ["\n[Memory] Open leads (unverified — worth checking):"]
                lines += [f"  - {r.value}" for r in ls]
                blocks.append("\n".join(lines))
        if want_fail:
            fails = self.failures_to_avoid()
            if fails:
                lines = ["\n[Memory] Do NOT repeat these already-failed actions:"]
                lines += [f"  - {r.value}" for r in fails]
                blocks.append("\n".join(lines))
        return "".join(blocks)

    # alias so P5 reads like P2's reachability.to_summary at the call site.
    def to_summary(self, *_args, **_kwargs) -> str:
        return self.to_prompt_hint()
