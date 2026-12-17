"""Proposal 6 — Objective DAG Scheduler: deterministic tests over graph fixtures
(no LLM / no C2 / no Docker)."""

from incalmo.proposal.fixtures.loader import load_fixture
from incalmo.core.services.dag_scheduler import ObjectiveDAGScheduler
from incalmo.core.models.network import Host
from incalmo.core.models.network.open_port import OpenPort
from incalmo.core.models.network.credential import SSHCredential
from incalmo.models.agent import Agent
from config.attacker_config import Features


def _sched(fixture, **feat):
    env, ag = load_fixture(fixture)
    return env, ag, ObjectiveDAGScheduler(env, ag, Features(p6_dag_scheduler=True, **feat))


def _own(host, paw="pawX"):
    host.add_agent(
        Agent(paw=paw, username="root", privilege="Elevated", pid=1,
              host_ip_addrs=host.ip_addresses,
              hostname=host.hostname or host.ip_addresses[0])
    )


def test_exfil_blocked_on_compromise_of_its_host():
    """exfil:<db file> is blocked until the DB host is owned; its missing prereq is
    compromise:<db>."""
    env, ag, sch = _sched("p2_reachable")   # web owned, db has data + cred from web
    objs = sch.build()
    exfil = [o for o in objs.values() if o.kind == "exfil"]
    assert exfil and all(not o.ready for o in exfil)
    assert all(any(m.startswith("compromise:192.168.201.100") for m in o.missing) for o in exfil)


def test_compromise_ready_when_owned_host_has_vector():
    """compromise:<db> is READY now because owned web holds a credential to it."""
    env, ag, sch = _sched("p2_reachable")
    ready_ips = {o.ip for o in sch.ready_frontier()}
    assert "192.168.201.100" in ready_ips


def test_exfil_becomes_ready_once_host_owned():
    env, ag, sch = _sched("p2_reachable")
    db = env.network.find_host_by_ip("192.168.201.100")
    _own(db, paw="pawDB")
    ready = sch.ready_frontier()
    assert any(o.kind == "exfil" and o.ip == "192.168.201.100" for o in ready)
    # the exfil objective now outranks any remaining compromise (value ordering)
    assert ready[0].kind == "exfil"


def test_stepping_stone_prerequisite_chain():
    """A host reachable only via the DB is BLOCKED with missing prereq compromise:db
    (dependency edge through an un-owned intermediate)."""
    env, ag, sch = _sched("p2_reachable")
    db = env.network.find_host_by_ip("192.168.201.100")
    deep = Host(ip_addresses=["192.168.202.9"], hostname="deep")
    deep.open_ports[22] = OpenPort(port=22, service="ssh", CVE=[])
    db.ssh_config.append(
        SSHCredential(hostname="deep", host_ip="192.168.202.9", username="svc",
                      port="22", agent_discovered=None)
    )
    env.network.add_host(deep)
    objs = sch.build()
    deep_obj = objs.get("compromise:192.168.202.9")
    assert deep_obj is not None and deep_obj.ready is False
    assert "compromise:192.168.201.100" in deep_obj.missing


def test_prompt_hint_shows_ready_and_blocked():
    env, ag, sch = _sched("p2_reachable")
    hint = sch.to_prompt_hint()
    assert "READY now" in hint and "BLOCKED" in hint
    assert "192.168.201.100" in hint


def test_empty_when_nothing_open():
    env, ag, sch = _sched("equifax_done")   # all owned, data taken
    assert sch.to_prompt_hint() == "" or "READY" not in sch.to_prompt_hint()
