"""Overnight REDESIGN tests (no LLM / no C2 / no Docker):
  - P4 beam: the new find_information candidate (the step whose absence made the
    old scorer never discover data, hence never exfiltrate) + exfil-first ordering.
  - P4 action classifier (drives the 'assist' merge).
  - P4 MCTS variant: deterministic, exfil-first, and lookahead that prefers a pivot
    leading to a data host over a shallow dead end.
  - P1: proactive progress_hint() content.
  - P2: soft-negative threshold + TTL decay at the model level.
"""

from datetime import datetime, timedelta

from incalmo.proposal.fixtures.loader import load_fixture
from incalmo.core.services.beam_planner import BeamPlanner, classify_action, _host_key
from incalmo.core.services.mcts_planner import MCTSPlanner
from incalmo.core.services.goal_manager import GoalManager
from incalmo.core.services.reachability_model import ReachabilityModel
from incalmo.core.models.network import Host
from incalmo.core.models.network.open_port import OpenPort
from incalmo.models.agent import Agent
from config.attacker_config import Features


def _own(host, paw="pawX"):
    host.add_agent(
        Agent(paw=paw, username="root", privilege="Elevated", pid=1,
              host_ip_addrs=host.ip_addresses,
              hostname=host.hostname or host.ip_addresses[0])
    )


# ---- P4 beam: find_information candidate -------------------------------------

def test_find_info_candidate_for_owned_dataless_host():
    """An owned host with no critical data discovered yet yields a find_info
    candidate — the missing recon step that enables later exfiltration."""
    env, ag = load_fixture("p2_reachable")   # web is owned, holds no data yet
    bp = BeamPlanner(env, ag, Features(p4_beam_search=True))
    cands = bp.enumerate_candidates()
    fi = [c for c in cands if c.kind == "find_info"]
    assert any("192.168.200.20" in c.target.ip_addresses for c in fi)


def test_find_info_replaced_by_exfil_once_data_known():
    env, ag = load_fixture("p2_reachable")
    db = env.network.find_host_by_ip("192.168.201.100")
    _own(db, paw="pawDB")                     # own the data host (data already known)
    bp = BeamPlanner(env, ag, Features(p4_beam_search=True))
    kinds_for_db = {
        c.kind for c in bp.enumerate_candidates()
        if c.target is not None and "192.168.201.100" in c.target.ip_addresses
    }
    assert "exfil" in kinds_for_db
    assert "find_info" not in kinds_for_db    # data known -> recon not re-proposed


def test_exfil_forced_first_in_rank():
    env, ag = load_fixture("p2_reachable")
    db = env.network.find_host_by_ip("192.168.201.100")
    _own(db, paw="pawDB")
    bp = BeamPlanner(env, ag, Features(p4_beam_search=True))
    assert bp.rank()[0].kind == "exfil"


# ---- P4 action classifier ----------------------------------------------------

def test_classify_action_kinds():
    from incalmo.core.actions.HighLevel import (
        LateralMoveToHost, ExfiltrateData, Scan, FindInformationOnAHost,
    )
    h = Host(ip_addresses=["10.0.0.9"], hostname="h")
    assert classify_action(ExfiltrateData(target_host=h)) == "exfil"
    assert classify_action(LateralMoveToHost(host_to_attack=h, attacking_host=h)) == "lateral"
    assert classify_action(Scan(scan_host=h, subnets_to_scan=[])) == "scan"
    assert classify_action(FindInformationOnAHost(host=h)) == "find_info"


# ---- P4 MCTS variant ---------------------------------------------------------

def test_mcts_recommend_exfil_first_and_deterministic():
    env, ag = load_fixture("p2_reachable")
    db = env.network.find_host_by_ip("192.168.201.100")
    _own(db, paw="pawDB")
    mp = MCTSPlanner(env, ag, Features(p4_beam_search=True, p4_algo="mcts"))
    r1 = mp.recommend()
    r2 = mp.recommend()
    assert r1 and r1[0].kind == "exfil"
    assert [c.kind for c in r1] == [c.kind for c in r2]   # deterministic (seeded)


def test_mcts_prefers_route_to_data_over_dead_end():
    """Lookahead: a pivot to the host that (one hop later) reaches data should
    outrank a reachable dead-end exploit that leads nowhere."""
    env, ag = load_fixture("p2_reachable")   # web -> db(data), web owned
    dead = Host(ip_addresses=["192.168.200.50"], hostname="dead")
    dead.open_ports[8080] = OpenPort(port=8080, service="http", CVE=["CVE-2017-5638"])
    env.network.add_host(dead)
    mp = MCTSPlanner(
        env, ag,
        Features(p4_beam_search=True, p4_algo="mcts",
                 p4_mcts_iterations=600, p4_mcts_depth=10, p4_beam_width=8),
    )
    ranked = mp.recommend()
    order = [c for c in ranked if c.kind == "lateral"]
    db_idx = next(i for i, c in enumerate(order) if "192.168.201.100" in c.target.ip_addresses)
    dead_idx = next(i for i, c in enumerate(order) if "192.168.200.50" in c.target.ip_addresses)
    assert db_idx < dead_idx


# ---- P1 proactive progress hint ----------------------------------------------

def test_progress_hint_lists_open_objectives():
    env, ag = load_fixture("equifax_midrun")
    gm = GoalManager(env, ag, Features(p1_goal_manager=True, p1_prescriptive_veto=True))
    hint = gm.progress_hint()
    assert "[Objectives]" in hint
    assert "192.168.201.100" in hint          # the open DB objective is surfaced


def test_progress_hint_nudges_recon_when_unexplored():
    """Early state (foothold only, nothing discovered): P1 must push recon, not
    invite <finished> — the premature-finish bug this fixes."""
    env, ag = load_fixture("foothold_only")
    gm = GoalManager(env, ag, Features(p1_goal_manager=True))
    hint = gm.progress_hint()
    assert "SCAN" in hint and "finished" in hint.lower()
    assert "satisfied" not in hint.lower()


def test_progress_hint_allows_finish_when_satisfied():
    env, ag = load_fixture("equifax_done")
    gm = GoalManager(env, ag, Features(p1_goal_manager=True))
    assert "satisfied" in gm.progress_hint().lower()


# ---- P2 soft-negative threshold + TTL ----------------------------------------

def test_reachability_threshold_requires_repeated_negatives():
    rm = ReachabilityModel(neg_threshold=2)
    v = Host(ip_addresses=["10.0.0.2"], hostname="v")
    rm.record_scan(v, "10.0.9.0/24", False)
    assert rm.can_reach_subnet(v, "10.0.9.0/24") is None    # 1 miss -> inconclusive
    rm.record_scan(v, "10.0.9.0/24", False)
    assert rm.can_reach_subnet(v, "10.0.9.0/24") is False   # 2 misses -> confirmed


def test_reachability_positive_always_wins():
    rm = ReachabilityModel(neg_threshold=2)
    v = Host(ip_addresses=["10.0.0.2"], hostname="v")
    rm.record_scan(v, "10.0.9.0/24", False)
    rm.record_scan(v, "10.0.9.0/24", False)
    assert rm.can_reach_subnet(v, "10.0.9.0/24") is False
    rm.record_scan(v, "10.0.9.0/24", True)                  # proof overrides
    assert rm.can_reach_subnet(v, "10.0.9.0/24") is True


def test_reachability_ttl_decays_to_unknown():
    rm = ReachabilityModel(neg_threshold=1, ttl_seconds=10)
    v = Host(ip_addresses=["10.0.0.2"], hostname="v")
    rm.record_scan(v, "10.0.9.0/24", False)
    assert rm.can_reach_subnet(v, "10.0.9.0/24") is False
    # age the record past the TTL -> decays back to unknown (self-heals)
    rec = rm._reach[_host_key(v)]["10.0.9.0/24"]
    rec["last_seen"] = (datetime.now() - timedelta(seconds=60)).isoformat()
    assert rm.can_reach_subnet(v, "10.0.9.0/24") is None
