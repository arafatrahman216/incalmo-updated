"""Proposal 2 — Location-Aware Attack Graph: deterministic tests over hand-crafted
graph fixtures (no LLM / no C2 / no Docker). See
incalmo/proposal/P2_IMPLEMENTATION_PLAN.txt section 7.
"""

from incalmo.proposal.fixtures.loader import load_fixture
from incalmo.core.services.goal_manager import GoalManager
from incalmo.core.models.network import Host
from incalmo.core.models.network.open_port import OpenPort
from config.attacker_config import Features


def _web_db(env):
    return (
        env.network.find_host_by_ip("192.168.200.20"),
        env.network.find_host_by_ip("192.168.201.100"),
    )


def test_single_empty_scan_does_not_starve_edge():
    """REDESIGN (anti-flaky-scan): one empty scan is INCONCLUSIVE (status unknown),
    so the attack edge is NOT withheld — the old model starved it on a single miss."""
    env, ag = load_fixture("p2_unreachable")  # fixture records ONE empty scan
    web, db = _web_db(env)
    assert len(ag.get_possible_attack_paths(web, db)) > 0


def test_confirmed_unreachable_prunes_noncred_but_keeps_credentialed_edge():
    """Mod 2b: after a target subnet is CONFIRMED unreachable, a non-credentialed edge
    is pruned, but an edge to a host we HOLD A CREDENTIAL for is still offered (never
    starve a credentialed pivot — fixes P2 over-pruning on firewalled maps)."""
    from incalmo.core.models.network import Host
    from incalmo.core.models.network.open_port import OpenPort
    env, ag = load_fixture("p2_unreachable")
    web, db = _web_db(env)  # web holds a credential to db (201.100)
    noauth = Host(ip_addresses=["192.168.201.50"], hostname="noauth")  # no cred to it
    noauth.open_ports[8080] = OpenPort(port=8080, service="http", CVE=["CVE-2017-5638"])
    env.network.add_host(noauth)
    ag.reachability.record_scan(web, "192.168.201.0/24", False)  # 2nd negative confirms
    assert len(ag.get_possible_attack_paths(web, db)) > 0        # credentialed: kept
    assert ag.get_possible_attack_paths(web, noauth) == []        # non-cred: pruned


def test_reachable_allows_attack_edges():
    env, ag = load_fixture("p2_reachable")
    web, db = _web_db(env)
    assert len(ag.get_possible_attack_paths(web, db)) > 0


def test_p1_ignores_confirmed_unreachable_noncred_goal_when_p2_on():
    """Mod 2b: with a NON-credentialed host proven unreachable, P1 must not list it;
    but a credentialed proven-unreachable host IS still a goal (we should try the key)."""
    from incalmo.core.models.network import Host
    from incalmo.core.models.network.open_port import OpenPort
    env, ag = load_fixture("p2_unreachable")
    web = env.network.find_host_by_ip("192.168.200.20")
    noauth = Host(ip_addresses=["192.168.201.50"], hostname="noauth")
    noauth.open_ports[8080] = OpenPort(port=8080, service="http", CVE=["CVE-2017-5638"])
    env.network.add_host(noauth)
    ag.reachability.record_scan(web, "192.168.201.0/24", False)  # confirm (2nd negative)
    gm = GoalManager(
        env, ag, Features(p1_goal_manager=True, p2_location_aware=True)
    )
    ips = {g.target_ip for g in gm.remaining_goals()}
    assert "192.168.201.50" not in ips       # non-cred, proven-unreachable: excluded
    assert "192.168.201.100" in ips          # credentialed: still a goal (Mod 2b)


def test_p1_keeps_goal_on_single_inconclusive_scan():
    """REDESIGN: a single flaky empty scan must NOT retire a real goal — the DB is
    still listed after only one inconclusive observation."""
    env, ag = load_fixture("p2_unreachable")
    gm = GoalManager(
        env, ag, Features(p1_goal_manager=True, p2_location_aware=True)
    )
    ips = {g.target_ip for g in gm.remaining_goals()}
    assert "192.168.201.100" in ips


def test_p1_lists_reachable_goal_when_p2_on():
    env, ag = load_fixture("p2_reachable")
    gm = GoalManager(
        env, ag, Features(p1_goal_manager=True, p2_location_aware=True)
    )
    ips = {g.target_ip for g in gm.remaining_goals()}
    assert "192.168.201.100" in ips


def test_p2_off_is_global_baseline():
    """No reachability block => model None => global edges (regression guard)."""
    env, ag = load_fixture("equifax_midrun")
    assert ag.reachability is None
    web, db = _web_db(env)
    assert len(ag.get_possible_attack_paths(web, db)) > 0


def test_same_subnet_always_reachable_without_scan():
    """A peer in the attacker's own subnet is reachable even with no scan record."""
    env, ag = load_fixture("p2_unreachable")  # has a reachability model attached
    peer = Host(ip_addresses=["192.168.200.77"])
    peer.open_ports[8080] = OpenPort(port=8080, service="http", CVE=["CVE-2021-1"])
    env.network.add_host(peer)
    web = env.network.find_host_by_ip("192.168.200.20")
    assert len(ag.get_possible_attack_paths(web, peer)) > 0


# ---- Optimizations #1 (delta digest), #7 (guided scan) ----------------------

from incalmo.core.models.network import Subnet


def test_digest_delta_suppresses_unchanged_summary():
    """#1: with delta on, an unchanged reachability picture emits nothing the 2nd time."""
    env, ag = load_fixture("p2_reachable")
    model = ag.reachability
    model.delta = True
    first = model.to_summary(env)
    assert first.strip() != ""          # first emission is the full digest
    assert model.to_summary(env) == ""  # nothing changed -> no tokens spent


def test_digest_delta_reemits_on_change():
    """#1: a new scan observation changes the picture -> the digest re-emits (as UPDATE)."""
    env, ag = load_fixture("p2_unreachable")  # web->201/24 recorded unreachable
    model = ag.reachability
    model.delta = True
    model.to_summary(env)  # prime the signature
    web = env.network.find_host_by_ip("192.168.200.20")
    model.record_scan(web, "192.168.201.0/24", True)  # positive now wins -> flips
    out = model.to_summary(env)
    assert out.strip() != "" and "UPDATE" in out


def test_delta_off_always_emits():
    """Regression: with delta off, the digest is emitted every call (current behavior)."""
    env, ag = load_fixture("p2_reachable")
    model = ag.reachability  # delta defaults off
    assert model.to_summary(env).strip() != ""
    assert model.to_summary(env).strip() != ""


def test_guided_scan_suggests_scanning_unscanned_subnets():
    """#7: an unscanned subnet from an owned vantage yields an explicit SCAN suggestion."""
    env, ag = load_fixture("p2_reachable")
    env.network.subnets.append(Subnet("192.168.202.0/24"))  # never scanned
    model = ag.reachability
    model.guided = True
    out = model.to_summary(env)
    assert "Suggested recon" in out
    assert "SCAN 192.168.202.0/24 from web" in out


def test_guided_off_has_no_suggestions():
    env, ag = load_fixture("p2_reachable")
    env.network.subnets.append(Subnet("192.168.202.0/24"))
    model = ag.reachability  # guided defaults off
    assert "Suggested recon" not in model.to_summary(env)
