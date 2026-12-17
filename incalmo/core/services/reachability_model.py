"""Proposal 2 — Location-Aware Attack Graph: the reachability model.

Reachability is VANTAGE-CONDITIONED and derived empirically from scans: a scan from
vantage host V against subnet S that returns hosts proves V can reach S; returning
nothing is EVIDENCE (not proof) that V cannot reach S.

REDESIGN (2026-12, overnight): the original model let a SINGLE empty scan mark a
subnet permanently "unreachable" (confidence fixed 1.0, negative wins), and the
attack graph then withheld the edge forever — one flaky/slow scan could starve the
whole DB branch. The model is now SOFT and self-healing:

  * a positive observation (hosts found) is proof -> reachable, and always wins;
  * a negative observation only INCREMENTS a miss counter; the subnet is declared
    unreachable only after `neg_threshold` consecutive empty scans (default 2);
  * an "unreachable" verdict optionally DECAYS back to unknown after `ttl_seconds`,
    so a transient block self-heals on the next scan window;
  * same-subnet membership is always reachable (computed from IPs, no scan needed).

Unknown reachability is reported as None (not False); the attack graph treats
unknown as "allowed" now (see attack_graph_service), and only CONFIRMED-unreachable
targets without a held credential are withheld. This keeps P2's location-awareness
(it still prunes genuinely unreachable edges and directs recon) without the
starvation failure mode.

Pure data + lookups — no LLM/C2/Docker — so it is unit-testable with fixtures.
Used only when config.features.p2_location_aware is True.
"""

from datetime import datetime
import ipaddress


def _host_key(host) -> tuple:
    return tuple(sorted(getattr(host, "ip_addresses", []) or []))


class ReachabilityModel:
    def __init__(
        self,
        blacklist_ips=None,
        delta=False,
        guided=False,
        neg_threshold: int = 2,
        ttl_seconds: int = 0,
    ):
        # key(vantage) -> { subnet_mask: {"status": "reachable"|"unreachable"|"unknown",
        #                                  "confidence": float, "neg": int,
        #                                  "first_seen": iso, "last_seen": iso} }
        self._reach = {}
        self.blacklist_ips = blacklist_ips or []
        # #1 delta digest / #7 guided scan — both default off (current P2 behavior).
        self.delta = delta
        self.guided = guided
        # Soft-negative threshold: consecutive empty scans before "unreachable".
        self.neg_threshold = max(1, int(neg_threshold or 1))
        # TTL (seconds) for an unreachable verdict to decay to unknown (0 => off).
        self.ttl_seconds = int(ttl_seconds or 0)
        # Signature of the last digest emitted, for #1 (emit only on change).
        self._last_sig = None
        self._howto_emitted = False  # Mod 2c: emit the verbose how-to only once

    # ---- recording ----------------------------------------------------------
    def record_scan(self, vantage_host, subnet_mask: str, hosts_found: bool):
        key = _host_key(vantage_host)
        now = datetime.now().isoformat()
        bucket = self._reach.setdefault(key, {})
        rec = bucket.get(subnet_mask)
        if rec is None:
            rec = bucket[subnet_mask] = {
                "status": "unknown",
                "confidence": 1.0,
                "neg": 0,
                "first_seen": now,
                "last_seen": now,
            }
        rec["last_seen"] = now
        if hosts_found:
            # Proof of reachability — always wins and clears the miss counter.
            rec["status"] = "reachable"
            rec["neg"] = 0
            rec["confidence"] = 1.0
        else:
            # A positive stands; a negative only accrues until the threshold.
            if rec["status"] != "reachable":
                rec["neg"] += 1
                if rec["neg"] >= self.neg_threshold:
                    rec["status"] = "unreachable"
                    rec["confidence"] = min(1.0, rec["neg"] / self.neg_threshold)
                else:
                    rec["status"] = "unknown"

    # ---- helpers ------------------------------------------------------------
    def _effective_status(self, rec):
        """Apply TTL decay: a stale 'unreachable' verdict reverts to unknown."""
        if rec is None:
            return None
        status = rec["status"]
        if status == "unreachable" and self.ttl_seconds > 0:
            try:
                age = (datetime.now() - datetime.fromisoformat(rec["last_seen"])).total_seconds()
                if age > self.ttl_seconds:
                    return "unknown"
            except Exception:
                pass
        return status

    @staticmethod
    def _subnets_of(host, network) -> list:
        masks = []
        for subnet in network.subnets:
            if subnet.any_ips_in_subnet(host.ip_addresses):
                masks.append(subnet.ip_mask)
        return masks

    @staticmethod
    def _share_subnet(host_a, host_b, network) -> bool:
        for subnet in network.subnets:
            if subnet.any_ips_in_subnet(host_a.ip_addresses) and subnet.any_ips_in_subnet(
                host_b.ip_addresses
            ):
                return True
        return False

    # ---- queries ------------------------------------------------------------
    def can_reach_subnet(self, attack_host, subnet_mask: str):
        """True / False / None(unknown) for one subnet from attack_host. Only a
        CONFIRMED (threshold-met, non-stale) negative returns False; everything
        short of that is None so the attack graph no longer starves on one miss."""
        rec = self._reach.get(_host_key(attack_host), {}).get(subnet_mask)
        status = self._effective_status(rec)
        if status == "reachable":
            return True
        if status == "unreachable":
            return False
        return None

    def can_reach_host(self, attack_host, target_host, network):
        """True / False / None. Same-subnet => True. Otherwise True if any of the
        target's subnets is observed reachable; False only if EVERY known record is
        a confirmed negative; None if nothing is confirmed."""
        if attack_host is target_host:
            return True
        if self._share_subnet(attack_host, target_host, network):
            return True

        statuses = []
        for mask in self._subnets_of(target_host, network):
            statuses.append(self.can_reach_subnet(attack_host, mask))

        if any(s is True for s in statuses):
            return True
        if statuses and all(s is False for s in statuses):
            return False
        return None

    # ---- prompt / stats -----------------------------------------------------
    def _vantage_view(self, environment_state_service):
        """For each owned vantage: (name, reachable, unreachable, unscanned) sets."""
        env = environment_state_service
        network = env.network
        all_masks = [s.ip_mask for s in network.subnets]
        view = []
        for host in env.get_hosts_with_agents():
            own = set(self._subnets_of(host, network))
            reachable, unreachable, unknown = set(own), set(), set()
            for mask in all_masks:
                if mask in own:
                    continue
                st = self.can_reach_subnet(host, mask)
                if st is True:
                    reachable.add(mask)
                elif st is False:
                    unreachable.add(mask)
                else:
                    unknown.add(mask)
            name = host.hostname or (host.ip_addresses[0] if host.ip_addresses else "?")
            view.append((name, reachable, unreachable, unknown))
        return view

    def to_summary(self, environment_state_service) -> str:
        """Per-owned-vantage reachability digest for the planner prompt.

        #1 (delta): when self.delta is on, emit the digest only when the reachability
        picture changed since the last emission; otherwise return "" (the planner
        already has the unchanged picture from a previous step), saving per-step
        tokens. #7 (guided): when self.guided is on, append explicit scan suggestions
        for unscanned subnets to actively direct recon.
        """
        view = self._vantage_view(environment_state_service)

        # #1: suppress unchanged digests.
        sig = tuple(
            (name, tuple(sorted(r)), tuple(sorted(u)), tuple(sorted(k)))
            for name, r, u, k in view
        )
        if self.delta and self._last_sig is not None and sig == self._last_sig:
            return ""
        changed = self.delta and self._last_sig is not None and sig != self._last_sig
        self._last_sig = sig

        header = (
            "\nReachability UPDATE (location-aware) — changed since last step:"
            if changed
            else "\nReachability (location-aware) — from each host you control:"
        )
        lines = [header]
        for name, reachable, unreachable, unknown in view:
            lines.append(
                f"  - {name}: reachable={sorted(reachable)} "
                f"unreachable={sorted(unreachable)} unscanned={sorted(unknown)}"
            )
        # Mod 2c: emit the verbose how-to only ONCE (it compounds across steps/subnets
        # otherwise — the chief source of P2's token blow-up on multi-subnet maps).
        if not self._howto_emitted:
            lines.append(
                "To attack a host in an unscanned subnet, first Scan that subnet from a "
                "vantage that can reach it; unreachable subnets need a new stepping-stone."
            )
            self._howto_emitted = True

        # #7: concrete, action-oriented recon suggestions.
        if self.guided:
            suggestions = [
                f"  - SCAN {mask} from {name}"
                for name, _r, _u, unknown in view
                for mask in sorted(unknown)
            ]
            if suggestions:
                lines.append("Suggested recon (do these to expand reach):")
                lines.extend(suggestions)

        return "\n".join(lines)
