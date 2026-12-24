"""Proposal 5 — Structured Memory: deterministic tests over hand-built event lists
(no LLM / no C2 / no Docker). P5 is event-driven, so we feed it the same event
objects the orchestrators produce and assert on the records and the prompt digest.
"""

from incalmo.core.services.structured_memory import StructuredMemory
from incalmo.core.models.events import (
    InfectedNewHost,
    ExfiltratedData,
    CriticalDataFound,
    SSHCredentialFound,
    FilesFound,
    HostsDiscovered,
    ServicesDiscoveredOnHost,
)
from incalmo.models.agent import Agent
from config.attacker_config import Features


# ---- lightweight stubs (P5 only reads env.exfiltrated_data, defensively) -------
class _Env:
    def __init__(self):
        self.exfiltrated_data = []


class _HostStub:
    def __init__(self, ip):
        self._ip = ip
        self.ip_addresses = [ip]   # real Host exposes this; _action_target_ip reads it

    def get_ip_address(self):
        return self._ip


class _TargetAction:
    """Stand-in for an action whose target IP P5 reads for a failure signature."""

    def __init__(self, ip):
        self.target_host = _HostStub(ip)


def _agent(hostname, ip, paw="paw1"):
    return Agent(
        paw=paw, username="root", privilege="Elevated", pid=1,
        host_ip_addrs=[ip], hostname=hostname,
    )


def _mem(**feat):
    return StructuredMemory(_Env(), Features(p5_structured_memory=True, **feat))


# ---- failure memory (the highest-value tier) ----------------------------------
def test_failed_action_is_surfaced_and_counted():
    m = _mem()
    act = _TargetAction("10.0.0.9")
    m.observe(act, events=[], success=False, step=1)
    m.observe(act, events=[], success=False, step=2)
    fails = m.failures_to_avoid()
    assert len(fails) == 1
    assert fails[0].fail_count == 2
    assert "10.0.0.9" in fails[0].value
    assert "Do NOT repeat" in m.to_prompt_hint()


def test_success_resolves_a_prior_failure():
    m = _mem()
    act = _TargetAction("10.0.0.9")
    m.observe(act, events=[], success=False, step=1)
    assert m.failures_to_avoid()
    # the same (action, target) later verifies -> drop it from the avoid list.
    m.observe(act, events=[InfectedNewHost(_agent("web", "10.0.0.1"),
                                           _agent("db", "10.0.0.9"))],
              success=True, step=3)
    assert m.failures_to_avoid() == []


def test_failure_memory_can_be_disabled():
    m = _mem(p5_failure_memory=False)
    m.observe(_TargetAction("10.0.0.9"), events=[], success=False, step=1)
    assert "Do NOT repeat" not in m.to_prompt_hint()


# ---- fact tiers + resolution --------------------------------------------------
def test_critical_data_fact_recorded_then_resolved_on_exfiltration():
    m = _mem()
    host = _HostStub("10.0.0.5")
    ev = CriticalDataFound(host, _agent("db", "10.0.0.5"), ["/root/secret.txt"])
    m.observe(_TargetAction("10.0.0.5"), events=[ev], success=True, step=1)
    facts = m.relevant_facts()
    assert any("secret.txt" in f.value for f in facts)
    # once exfiltrated, the lead is resolved and leaves the digest.
    m.observe(_TargetAction("10.0.0.5"),
              events=[ExfiltratedData("/root/secret.txt", "deadbeef")],
              success=True, step=2)
    assert not any("secret.txt" in f.value for f in m.relevant_facts())


def test_credential_lead_resolved_when_host_owned():
    m = _mem()
    cred_ev = SSHCredentialFound(_agent("web", "10.0.0.1"), hostname="db",
                                 ssh_username="svc", ssh_host="10.0.0.9", port="22")
    m.observe(_TargetAction("10.0.0.1"), events=[cred_ev], success=True, step=1)
    assert any("svc@10.0.0.9" in f.value for f in m.relevant_facts())
    # owning host "db" spends the credential lead to it.
    m.observe(_TargetAction("10.0.0.9"),
              events=[InfectedNewHost(_agent("web", "10.0.0.1"),
                                      _agent("db", "10.0.0.9"))],
              success=True, step=2)
    assert not any("svc@10.0.0.9" in f.value for f in m.relevant_facts())


def test_actionable_facts_rank_above_recon():
    m = _mem()
    # recon facts observed LATER would win on recency, but actionable leads outrank.
    m.observe(_TargetAction("10.0.0.2"),
              events=[ServicesDiscoveredOnHost("10.0.0.2", {22: "ssh"})],
              success=True, step=1)
    m.observe(_TargetAction("10.0.0.5"),
              events=[CriticalDataFound(_HostStub("10.0.0.5"),
                                        _agent("db", "10.0.0.5"), ["/root/x"])],
              success=True, step=2)
    m.observe(_TargetAction("10.0.0.3"),
              events=[HostsDiscovered("10.0.0.0/24", ["10.0.0.3"])],
              success=True, step=3)
    top = m.relevant_facts()[0]
    assert top.related_goal == "critical_data"


# ---- hypotheses / leads tier (off by default) ---------------------------------
def test_leads_hidden_by_default_shown_when_enabled():
    files_ev = FilesFound(_agent("web", "10.0.0.1"), ["/home/u/notes.txt"])
    m_off = _mem()
    m_off.observe(_TargetAction("10.0.0.1"), events=[files_ev], success=True, step=1)
    assert "Open leads" not in m_off.to_prompt_hint()

    m_on = _mem(p5_surface_leads=True)
    m_on.observe(_TargetAction("10.0.0.1"), events=[files_ev], success=True, step=1)
    assert "Open leads" in m_on.to_prompt_hint()


# ---- caching-safety / emptiness ------------------------------------------------
def test_empty_digest_when_nothing_observed():
    assert _mem().to_prompt_hint() == ""


def test_fact_cap_keeps_digest_short():
    m = _mem(p5_max_facts=2)
    for i in range(5):
        m.observe(_TargetAction(f"10.0.0.{i}"),
                  events=[ServicesDiscoveredOnHost(f"10.0.0.{i}", {22: "ssh"})],
                  success=True, step=i)
    assert len(m.relevant_facts()) == 2


def test_default_flag_is_off():
    assert Features().p5_structured_memory is False
