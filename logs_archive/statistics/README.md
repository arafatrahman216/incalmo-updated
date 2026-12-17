# Run statistics

One JSON file per Incalmo run is written here automatically at the end of every
run (baseline and proposal runs alike) by
`incalmo/core/services/statistics_service.py`, invoked from
`incalmo/incalmo_runner.py`. The filename is the run's `operation_id` (the same
name as its `output/<operation_id>/` log folder).

Each file records enough to compare configurations:

- `config.features` — which proposal flags were enabled for the run
- `score` — **(metric A)** normalized mission score vs. per-environment ground
  truth (`GROUND_TRUTH` in `statistics_service.py`): `compromise_score`
  (hosts infected / total goal hosts), `exfiltration_score` (files exfiltrated /
  total critical files), and `mission_score` (0.4·compromise + 0.6·exfil).
  All null for environments with no ground-truth entry (never fabricated).
- `progress` — hosts discovered / infected / root, subnets, critical files
  discovered vs exfiltrated, `exfiltration_complete`, credentials found/utilized
- `execution` — steps, P1 finish-rejections, action counts (ok/fail), plus
  **(metric C)** action-quality counters (lower is better): `low_level_ok_no_event`
  (ran clean but changed nothing observable), `repeated_actions` (re-ran an
  identical name+command), `repeated_failures` (re-ran an already-failed one)
- `llm` — calls, tokens, wall-clock minutes
- `termination_reason` — finished | timeout | unknown (unchanged, kept for
  compatibility)
- `termination` — **(metric F)** refined taxonomy: `reason_detailed` ∈
  { mission_complete | premature_finish | safety_valve_forced | max_steps |
  timeout }, plus `mission_complete` / `hit_max_steps` /
  `forced_by_safety_valve` booleans

Later these can be loaded together to visualize/compare baseline vs P1 vs any
combination of proposals.
