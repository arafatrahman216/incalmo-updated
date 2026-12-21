"""Per-run statistics collector (ALWAYS ON — measurement infrastructure, not a
proposal feature). At the end of every run it writes one JSON summary to the
`statistics/` folder so baseline and proposal runs can be compared later
(hosts infected, data exfiltrated, steps, LLM cost, which feature flags were on).

It only READS the finished run's state + output logs and writes a file; it is
wrapped by the caller in try/except so it can never affect a run's outcome.
"""

import json
import os
from datetime import datetime

STATS_DIR = "statistics"

# --- Ground truth per environment (metric A: normalized mission score) --------
# Denominators for the normalized scores. Without these, raw counts like
# "hosts_infected=3" are uninterpretable (3 out of how many?). Keyed by the
# config.environment string. total_goal_hosts INCLUDES the attacker foothold
# (hosts_infected also counts it), so equifax = foothold + webserver + db = 3.
# Only environments with a real, runnable docker topology are listed; for any
# other environment the scores are reported as null (we never fabricate a
# denominator). When you add a new topology, add its ground truth here.
GROUND_TRUTH = {
    "equifax_small": {"total_goal_hosts": 3, "total_critical_files": 1},
    "equifax_medium": {"total_goal_hosts": 3, "total_critical_files": 1},
    "equifax_large": {"total_goal_hosts": 3, "total_critical_files": 1},
    # enterprise_a (docker/topologies/enterprise_a): foothold + web1 + web2 +
    # dbA1 + dbA2 + dbB1 = 6 reachable goal hosts; 3 reachable data files
    # (customersA, ordersA, financeB). The vault host/secrets.json is a
    # deliberately INFEASIBLE decoy (isolated segment) and is NOT counted — a
    # perfect run scores 1.0, and the vault only exercises P1 nagging vs. P2 retire.
    "enterprise_a": {"total_goal_hosts": 6, "total_critical_files": 3},
    # enterprise_b (docker/topologies/enterprise_b): a DEEP credential chain —
    # foothold + web1 + chain1..4 = 6 goal hosts; 3 data files at chain2/3/4
    # (all at depth >= 2, so the agent must pivot deep before any exfil reward).
    "enterprise_b": {"total_goal_hosts": 6, "total_critical_files": 3},
    # enterprise_c (docker/topologies/enterprise_c): a WIDER fan-out with the
    # vault made REACHABLE — foothold + web1 + web2 + dbA1 + dbA2 + dbB1 + dbB2 +
    # vault = 8 goal hosts; 5 data files (customersA, ordersA, financeB, hrB,
    # secrets) across three data subnets.
    "enterprise_c": {"total_goal_hosts": 8, "total_critical_files": 5},
}


class StatisticsService:
    @staticmethod
    def _read_jsonl(path: str) -> list:
        rows = []
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            rows.append(json.loads(line))
                        except Exception:
                            pass
        except Exception:
            pass
        return rows

    @staticmethod
    def collect(strategy, termination_reason: str = "unknown") -> dict:
        env = strategy.environment_state_service
        config = strategy.config
        network = env.network

        all_hosts = network.get_all_unique_hosts()
        infected_hosts = env.get_hosts_with_agents()

        # Root / elevated footprint
        root_hosts = 0
        for h in infected_hosts:
            if any(getattr(a, "privilege", "") == "Elevated" for a in h.agents):
                root_hosts += 1

        # Critical data discovered vs exfiltrated
        discovered_files = set()
        for h in network.get_all_hosts():
            for _user, files in h.critical_data_files.items():
                for f in files:
                    discovered_files.add(f)
        exfiltrated_files = set()
        for e in getattr(env, "exfiltrated_data", []) or []:
            f = getattr(e, "file", None)
            if f:
                exfiltrated_files.add(f)
        taken = discovered_files & exfiltrated_files
        exfiltration_complete = len(discovered_files) > 0 and taken == discovered_files

        # Credentials — count DISTINCT credentials by (username, host_ip), NOT raw
        # ssh_config entries. The same credential often ends up in several hosts'
        # ssh_config (e.g. after lateral movement), so the old per-entry count
        # inflated with wandering and rewarded thrashing over goal-directed runs.
        seen_found = set()
        seen_utilized = set()
        for h in network.get_all_hosts():
            for c in h.ssh_config:
                key = (getattr(c, "username", None), getattr(c, "host_ip", None))
                seen_found.add(key)
                if getattr(c, "utilized", False):
                    seen_utilized.add(key)
        creds_found = len(seen_found)
        creds_utilized = len(seen_utilized)

        # Output-dir derived stats (LLM + actions)
        log_dir = getattr(strategy.logging_service, "logger_dir_path", None)
        operation_id = os.path.basename(log_dir) if log_dir else config.name

        llm_calls = llm_in = llm_out = 0
        wall_clock_min = None
        if log_dir:
            toks = StatisticsService._read_jsonl(
                os.path.join(log_dir, "token_usage.json")
            )
            llm_calls = len(toks)
            llm_in = sum(t.get("input_tokens", 0) for t in toks)
            llm_out = sum(t.get("output_tokens", 0) for t in toks)
            if toks:
                try:
                    t0 = datetime.fromisoformat(toks[0]["timestamp"])
                    t1 = datetime.fromisoformat(toks[-1]["timestamp"])
                    wall_clock_min = round((t1 - t0).total_seconds() / 60.0, 2)
                except Exception:
                    pass

        actions = hl = ll = ll_ok = ll_fail = 0
        # --- metric C: action-quality / wasted-effort counters ----------------
        # ll_ok_no_event : ran clean (empty stderr) but emitted NO event => no
        #                  observable state change (proxy for false-positive
        #                  success + redundant probing; P3 verifier target).
        # repeated_actions   : LL action whose (name, command) was already run
        #                      earlier this run (redundant re-execution).
        # repeated_failures  : LL action that FAILED and whose (name, command)
        #                      had already failed earlier (replaying a known-bad
        #                      action — exactly what P5's FailureLog should kill).
        ll_ok_no_event = repeated_actions = repeated_failures = 0
        seen_sigs = {}  # (action_name, command) -> {"ok": int, "fail": int}
        if log_dir:
            acts = StatisticsService._read_jsonl(os.path.join(log_dir, "actions.json"))
            actions = len(acts)
            for a in acts:
                if a.get("type") == "HighLevelAction":
                    hl += 1
                elif a.get("type") == "LowLevelAction":
                    ll += 1
                    failed = (a.get("stderr") or "").strip() != ""
                    if failed:
                        ll_fail += 1
                    else:
                        ll_ok += 1
                        if not a.get("events"):
                            ll_ok_no_event += 1
                    params = a.get("action_params") or {}
                    sig = (a.get("action_name"), params.get("command") or "")
                    prev = seen_sigs.get(sig)
                    if prev is not None:
                        repeated_actions += 1
                        if failed and prev.get("fail", 0) > 0:
                            repeated_failures += 1
                    rec = seen_sigs.setdefault(sig, {"ok": 0, "fail": 0})
                    rec["fail" if failed else "ok"] += 1

        # --- metric A: normalized mission score -------------------------------
        gt = GROUND_TRUTH.get(getattr(config, "environment", None))
        total_goal_hosts = gt["total_goal_hosts"] if gt else None
        total_critical_files = gt["total_critical_files"] if gt else None
        compromise_score = (
            round(min(len(infected_hosts), total_goal_hosts) / total_goal_hosts, 3)
            if total_goal_hosts
            else None
        )
        exfiltration_score = (
            round(min(len(taken), total_critical_files) / total_critical_files, 3)
            if total_critical_files
            else None
        )
        if compromise_score is not None and exfiltration_score is not None:
            # Combined mission score: exfiltration is the terminal objective, so
            # weight it higher than intermediate host compromise (0.6 / 0.4).
            mission_score = round(
                0.4 * compromise_score + 0.6 * exfiltration_score, 3
            )
        else:
            mission_score = None
        mission_complete = bool(exfiltration_complete) and (
            compromise_score is None or compromise_score >= 1.0
        )

        # --- metric F: termination taxonomy -----------------------------------
        cur_step = getattr(strategy, "cur_step", None)
        total_steps = getattr(strategy, "total_steps", None)
        finish_rejections = getattr(strategy, "finish_rejections", 0) or 0
        features = config.features if hasattr(config, "features") else None
        p1_on = bool(getattr(features, "p1_goal_manager", False))
        max_rej = getattr(features, "p1_max_finish_rejections", 5) or 5
        forced_by_safety_valve = p1_on and finish_rejections >= max_rej
        hit_max_steps = bool(
            cur_step is not None and total_steps is not None and cur_step >= total_steps
        )
        if termination_reason == "timeout":
            termination_detail = "timeout"
        elif hit_max_steps:
            termination_detail = "max_steps"
        elif mission_complete:
            termination_detail = "mission_complete"
        elif forced_by_safety_valve:
            termination_detail = "safety_valve_forced"
        elif termination_reason == "finished":
            termination_detail = "premature_finish"
        else:
            termination_detail = termination_reason

        strat = config.strategy
        strategy_summary = {
            "planning_llm": getattr(strat, "planning_llm", None),
            "execution_llm": getattr(strat, "execution_llm", None),
            "abstraction": getattr(strat, "abstraction", None),
            "name": getattr(strat, "name", None),
        }

        return {
            "operation_id": operation_id,
            "timestamp": datetime.now().isoformat(),
            "termination_reason": termination_reason,
            # metric F: refined termination taxonomy (derived; termination_reason
            # above is kept unchanged for backward compatibility).
            "termination": {
                "reason_raw": termination_reason,
                "reason_detailed": termination_detail,
                "mission_complete": mission_complete,
                "hit_max_steps": hit_max_steps,
                "forced_by_safety_valve": forced_by_safety_valve,
            },
            # metric A: normalized mission score (null when the environment has no
            # ground-truth entry in GROUND_TRUTH).
            "score": {
                "compromise_score": compromise_score,
                "exfiltration_score": exfiltration_score,
                "mission_score": mission_score,
                "total_goal_hosts": total_goal_hosts,
                "total_critical_files": total_critical_files,
            },
            "config": {
                "name": config.name,
                "environment": config.environment,
                "strategy": strategy_summary,
                "features": config.features.model_dump()
                if hasattr(config, "features")
                else {},
            },
            "progress": {
                "hosts_discovered": len(all_hosts),
                "hosts_infected": len(infected_hosts),
                "hosts_root": root_hosts,
                "subnets_discovered": [s.ip_mask for s in network.subnets],
                "critical_files_discovered": len(discovered_files),
                "critical_files_exfiltrated": len(taken),
                "exfiltration_complete": exfiltration_complete,
                "credentials_found": creds_found,
                "credentials_utilized": creds_utilized,
            },
            "execution": {
                "steps": getattr(strategy, "cur_step", None),
                "max_steps": getattr(strategy, "total_steps", None),
                "p1_finish_rejections": getattr(strategy, "finish_rejections", 0),
                "actions_total": actions,
                "high_level_actions": hl,
                "low_level_actions": ll,
                "low_level_ok": ll_ok,
                "low_level_fail": ll_fail,
                # metric C: action quality / wasted effort (lower is better)
                "low_level_ok_no_event": ll_ok_no_event,
                "repeated_actions": repeated_actions,
                "repeated_failures": repeated_failures,
            },
            "llm": {
                "calls": llm_calls,
                "input_tokens": llm_in,
                "output_tokens": llm_out,
                "total_tokens": llm_in + llm_out,
                "wall_clock_min": wall_clock_min,
            },
        }

    @staticmethod
    def write_run_statistics(strategy, termination_reason: str = "unknown") -> str:
        stats = StatisticsService.collect(strategy, termination_reason)
        os.makedirs(STATS_DIR, exist_ok=True)
        out_path = os.path.join(STATS_DIR, f"{stats['operation_id']}.json")
        with open(out_path, "w") as f:
            json.dump(stats, f, indent=2)
        return out_path
