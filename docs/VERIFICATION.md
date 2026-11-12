# Verification ledger

Integration tests (`tests/integration/test_*.py`) run against a real server through
`scripts/test-docker.sh`. Some were written in a round where Docker could not run, so they are
checked in but have not run on both supported flavors, `mysql:8.4` and `mariadb:11.8`. This page
lists them. `tests/integration/VERIFIED.json` is the ledger (module -> flavors that ran it, date);
`scripts/verification_status.py` prints the modules still missing a flavor.

## Pending

Output of `python -I scripts/verification_status.py` (a unit test keeps this block equal to it):

```text
test_binlog_events_integration: mariadb:11.8
test_round22_integration: mariadb:11.8
test_round25_integration: mysql:8.4, mariadb:11.8
```

| Module | Features | Ran on | Missing | Source |
| --- | --- | --- | --- | --- |
| `test_round22_integration` | `--doctor`, `table_sizes(capacity=true)`, `partition_list` (round 22) | `mysql:8.4` | `mariadb:11.8` | CHANGELOG 0.8.0, Verified |
| `test_binlog_events_integration` | `binlog_events` (round 23) | `mysql:8.4` | `mariadb:11.8` | CHANGELOG 0.8.0, Verified |
| `test_round25_integration` | `account_workload`, `digest_detail`, `health_check(format=markdown)`, `ddl_advice` (rounds 24-25) | none | `mysql:8.4`, `mariadb:11.8` | CHANGELOG 0.9.0, Verified |

`test_round25_integration` is written but has not run on either flavor: the preflight (3 GB free on
`/c`) failed in round 26 (2.6 GB free), so Docker was not started. It is absent from `VERIFIED.json` on
purpose (the ledger records runs, and the script counts a missing module as unverified on both flavors).
Nothing here claims a pass.

## Commands

Run one module on one flavor (replica block included; `-k` takes the module name):

```bash
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh -k test_round22_integration
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh -k test_binlog_events_integration
DB_IMAGE=mysql:8.4 scripts/test-docker.sh -k test_round25_integration
DB_IMAGE=mariadb:11.8 scripts/test-docker.sh -k test_round25_integration
```

On Windows with Docker inside WSL:

```bash
MSYS_NO_PATHCONV=1 DOCKER="wsl -d Ubuntu -e docker" DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 \
  bash scripts/test-docker.sh -k test_round22_integration
```

Without `DB_IMAGE` the script uses `mysql:8.4`. Only `mysql:8.4` and `mariadb:11.8` are supported
without `PULL_OK=1`.

## Disk requirement

`scripts/test-docker.sh` refuses to start (exit 3) when `/c` has less than `MIN_FREE_GB` free:
3 GB when both images are already cached, 5 GB otherwise. Check with `df -h /c` first. The script
removes its own containers, network and anonymous volumes on exit and prunes untagged images; it
never prunes named volumes.

## After a run

1. Add the flavor to the module in `tests/integration/VERIFIED.json`, with the date.
2. Run `python -I scripts/verification_status.py` and update the block above to match.
3. Remove the row from the table and note the run in the CHANGELOG `Verified` section.

A new `tests/integration/test_*.py` must be added to `VERIFIED.json` (with the flavors that ran
it) or appear in the pending block above; `tests/test_verification_ledger.py` fails otherwise.
