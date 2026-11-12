# Verification ledger

Integration tests (`tests/integration/test_*.py`) run against a real server through
`scripts/test-docker.sh`. Some were written in a round where Docker could not run, so they are
checked in but have not run on both supported flavors, `mysql:8.4` and `mariadb:11.8`. This page
lists them. `tests/integration/VERIFIED.json` is the ledger (module -> flavors that ran it, date);
`scripts/verification_status.py` prints the modules still missing a flavor.

## Pending

Output of `python -I scripts/verification_status.py` (a unit test keeps this block equal to it):

```text
test_round28_integration: mysql:8.4, mariadb:11.8
```

`test_round28_integration` (gh-ost and pt-online-schema-change leftovers, encryption-at-rest
count, digest regression block) is checked in but has not run: the drive had under 3 GB free
when round 28 was cut, below the `test-docker.sh` preflight. Every other module ran on both
`mysql:8.4` and `mariadb:11.8` (ledger dates 2026-11-12). Run the two commands below with
`-k test_round28_integration`, then add the module to the ledger.

## Commands

Run one module on one flavor (replica block included; `-k` takes the module name):

```bash
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh -k test_round28_integration
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh -k test_round28_integration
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
