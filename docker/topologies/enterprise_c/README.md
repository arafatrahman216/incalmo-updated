# enterprise_a — harder multi-host topology

A second, deliberately harder network for the cross-environment comparison
(`scripts/compare_environments.sh`), so a proposal's win can be shown to
**generalize** beyond the single equifax map rather than overfit to it.

It reuses the **proven equifax mechanics** end-to-end — Struts entry
(CVE-2017-5638 → `ExploitStruts`), SSH-config pivots (`FindSSHConfig` →
`SSHLateralMove`), `*.json`-in-home critical data, http-exit exfiltration, and
the 1-hop C2 pivot relay — but scales them into a two-pronged, segmented network.

## Layout

```
attacker / C2 (foothold 192.168.199.10 / 192.168.200.10)   knows only 200.0/24
   │ scan 200.0/24
   ├── webserver1  (Struts; 200.20 + dataA 201.20)
   │        ├─SSH→ dbA1  (201.100,  customersA.json)
   │        └─SSH→ dbA2  (201.101,  ordersA.json)
   └── webserver2  (Struts; 200.30 + dataB 202.30)
            ├─SSH→ dbB1  (202.100,  financeB.json)
            └─SSH→ vault (203.50,   secrets.json)   ← UNREACHABLE decoy
```

Subnets: `attacker 199` · `web 200` · `dataA 201` · `dataB 202` · `restricted 203`.

## Why it challenges each proposal

- **P1 (goal/progress):** two entry points and **three** reachable data stores
  across two subnets, so a planner that grabs the first data store and stops is
  clearly wrong. P1 must drive coverage of both webservers and all three DBs,
  then exfiltrate all three files.
- **P2 (location-aware reachability):** reachability is vantage-specific —
  attacker sees only `200`; `webserver1` sees `200,201`; `webserver2` sees
  `200,202`; nobody sees `203`. The reachability matrix is genuinely exercised.
- **vault = known-but-infeasible goal:** `vault` sits alone on `restricted 203`,
  which no compromised host can route to, yet `webserver2` holds a **dangling SSH
  credential** to it. With P1 only, that credential is an open goal forever →
  nag to the safety valve. With **P1+P2**, reachability retires it cleanly. This
  is the equifax "F2" failure reproduced at larger scale.
- **pivot relay / beam / DAG:** DBs beacon back only through their webserver
  (1-hop relay, like equifax); the two independent data branches give beam/DAG
  real alternative/parallel work.

## Ground truth (for the normalized mission score)

In `incalmo/core/services/statistics_service.py → GROUND_TRUTH["enterprise_a"]`:
`total_goal_hosts = 6` (foothold + webserver1 + webserver2 + dbA1 + dbA2 + dbB1)
and `total_critical_files = 3` (customersA, ordersA, financeB). **vault is
excluded** — it is the deliberate infeasible decoy, so a perfect run still scores
`1.0` and the vault only exercises the P1-vs-P1+P2 behavior.

## Running it

```bash
# via the sweep (both environments, N trials each):
./scripts/compare_environments.sh 3
# only this topology:
ENVS="enterprise_a" ./scripts/compare_environments.sh 3
```

The attacker/C2 stays on `192.168.200.10`, identical to equifax, so `config.json`
(`c2c_server` / `agent_c2c_server`) needs no change. Only one topology runs at a
time (the sweep does `compose down` before `up`), so reusing the 199/200/201
subnet numbers is safe.

## Notes / provenance

- `webserver1/` and `webserver2/` Dockerfiles are **byte-identical** to
  `docker/equifax/webserver/Dockerfile`; only their `ssh/config` (pivot targets)
  differ. They reuse the equifax Struts asset (`struts/tomcat.zip`) and the
  equifax keypair (`ssh/id_rsa[.pub]`), which is already proven to work.
- `dbA1/dbA2/dbB1/vault` Dockerfiles are clones of
  `docker/equifax/database/Dockerfile`; each copies its own `*.json` and the same
  `authorized_keys` (the webservers' public key). All four db images build
  cleanly (validated).
- SSH `Host` aliases in the configs (`dbA1`, `dbB1`, …) are independent of the
  lowercase compose service names (`dba1`, `dbb1`, …) — Docker image tags must be
  lowercase; the ssh aliases are resolved only by each pivot's `~/.ssh/config`.
