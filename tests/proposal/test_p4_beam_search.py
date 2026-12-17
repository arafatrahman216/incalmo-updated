"""Proposal 4 — Bounded Beam Search: deterministic tests over hand-crafted graph
fixtures (no LLM / no C2 / no Docker). Covers the testable core — enumeration,
goal-distance heuristic, scoring preference, and failure demotion. The two execution
modes (p4_mode scorer/llm) are candidate ORDERING in llm_strategy and are exercised
live. See incalmo/proposal/P4_IMPLEMENTATION_PLAN.txt.
"""

from incalmo.proposal.fixtures.loader import load_fixture
from incalmo.core.services.beam_planner import BeamPlanner, _host_key
from incalmo.core.models.network import Host
from incalmo.core.models.network.open_port import OpenPort
from incalmo.models.agent import Agent
from config.attacker_config import Features


def _planner(fixture, **feat):
    env, ag = load_fixture(fixture)
    return env, ag, BeamPlanner(env, ag, Features(p4_beam_search=True, **feat))


def _own(host, paw="pawX"):
    host.add_agent(
        Agent(paw=paw, username="root", privilege="Elevated", pid=1,
              host_ip_addrs=host.ip_addresses, hostname=host.hostname or host.ip_addresses[0])
    )


def test_enumerate_includes_lateral_to_the_db():
    env, ag, bp = _planner("p2_reachable")
    cands = bp.enumerate_candidates()
    laterals = [c for c in cands if c.kind == "lateral"]
    assert any("192.168.201.100" in c.target.ip_addresses for c in laterals)


def test_goal_distance_bfs():
    env, ag, bp = _planner("p2_reachable")  # db (201.100) holds critical data
    dist = bp._goal_distances()
    db = env.network.find_host_by_ip("192.168.201.100")
    web = env.network.find_host_by_ip("192.168.200.20")
    assert dist[_host_key(db)] == 0          # the data host itself
    assert dist[_host_key(web)] == 1         # web holds a cred to the db -> one hop


def test_lateral_toward_data_outranks_dead_end():
    env, ag, bp = _planner("p2_reachable")
    # add a reachable dead-end host (same subnet as web, exploitable, but no route to data)
    dead = Host(ip_addresses=["192.168.200.50"], hostname="dead")
    dead.open_ports[8080] = OpenPort(port=8080, service="http", CVE=["CVE-2017-5638"])
    env.network.add_host(dead)

    cands = bp.enumerate_candidates()
    db_move = next(c for c in cands if c.kind == "lateral" and "192.168.201.100" in c.target.ip_addresses)
    dead_move = next(c for c in cands if c.kind == "lateral" and "192.168.200.50" in c.target.ip_addresses)
    assert bp.score(db_move) > bp.score(dead_move)


def test_exfil_ranks_top_once_data_host_is_owned():
    env, ag, bp = _planner("p2_reachable")
    db = env.network.find_host_by_ip("192.168.201.100")
    _own(db, paw="pawDB")  # we now control the data host
    ranked = bp.rank()
    assert ranked and ranked[0].kind == "exfil"
    assert "192.168.201.100" in ranked[0].target.ip_addresses


def test_failure_penalty_demotes_a_candidate():
    env, ag, bp = _planner("p2_reachable")
    c = next(c for c in bp.enumerate_candidates() if c.kind == "lateral")
    before = bp.score(c)
    bp.record_failure(c)
    after = bp.score(c)
    assert after < before


def test_beam_width_limits_rank_output():
    env, ag, bp = _planner("p2_reachable", p4_beam_width=1)
    assert len(bp.rank()) <= 1


def test_planner_is_pure_no_reachability_required():
    """P4 works with P2 off: enumeration falls back to global reachability."""
    env, ag = load_fixture("equifax_midrun")  # no reachability model attached
    bp = BeamPlanner(env, ag, Features(p4_beam_search=True))
    cands = bp.enumerate_candidates()
    assert any(c.kind == "lateral" for c in cands)
