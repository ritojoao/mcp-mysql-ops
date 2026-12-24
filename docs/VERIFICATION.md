# Verification ledger

Integration tests (`tests/integration/test_*.py`) run against a real server through
`scripts/test-docker.sh`. Some were written in a round where Docker could not run, so they are
checked in but have not run on both supported flavors, `mysql:8.4` and `mariadb:11.8`. This page
lists them. `tests/integration/VERIFIED.json` is the ledger (module -> flavors that ran it, date);
`scripts/verification_status.py` prints the modules still missing a flavor.

## Pending

Output of `python -I scripts/verification_status.py` (a unit test keeps this block equal to it):

```text
all verified
```

Every module ran on `mysql:8.4` and `mariadb:11.8`. On 2026-12-11 the full integration suite, replica block
included, also ran on `mysql:8.0` (8.0.46), `mariadb:10.6` (10.6.28), `mariadb:10.11` (10.11.20) and
`mariadb:11.4` (11.4.14), and again on `mysql:8.4` (8.4.13) and `mariadb:11.8`. No test failed. The ledger
records those flavors for every module (date 2026-12-11). Skips: 5 on MySQL, 8 on MariaDB 10.11, 11.4 and 11.8, 9 on MariaDB 10.6. Reasons: no recorded fixtures (3), statement digest consumer off (1,
`test_round25_integration`, every flavor), replica-only branch of `test_round33_integration` (1), `role_edges` is MySQL 8 only and
MariaDB GTID format (3, MariaDB), JSON histograms need MariaDB 10.7+ (1, 10.6).
`test_round33_integration` (failover_readiness) passed on `mysql:8.4` and on `mariadb:11.8` (5 passed,
1 skipped each, 2026-11-12).
`test_round31_integration` (TLS inputs, session defaults, GTID table and clone blocks) ran on both in
round 32.
`test_round28_integration` (osc leftovers, encryption-at-rest count, digest regression block) ran on
both in round 29. The osc trigger scan needs the TRIGGER privilege: `information_schema.TRIGGERS`
hides triggers from a user without it, so the test grants it on `opsdb`.

## Commands

Run one module on one flavor (replica block included; `-k` takes the module name):

```bash
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh -k test_round31_integration
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh -k test_round31_integration
```

Nothing is pending at the time of writing.

On Windows with Docker inside WSL:

```bash
MSYS_NO_PATHCONV=1 DOCKER="wsl -d Ubuntu -e docker" DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 \
  bash scripts/test-docker.sh -k test_round22_integration
```

Without `DB_IMAGE` the script uses `mysql:8.4`. Only `mysql:8.4` and `mariadb:11.8` are supported
without `PULL_OK=1`.
Older series need `PULL_OK=1`, for example `PULL_OK=1 DB_IMAGE=mariadb:10.6 WITH_REPLICA=1 scripts/test-docker.sh`.
`scripts/verification_status.py` still requires only `mysql:8.4` and `mariadb:11.8`.

## Disk requirement

`scripts/test-docker.sh` refuses to start (exit 3) when `FREE_PATH` has less than `MIN_FREE_GB` free:
3 GB when both images are already cached, 5 GB otherwise. `FREE_PATH` defaults to the first of `/c`,
`/mnt/c` and `/` that exists. Check with `df -h <path>` first. The script removes its own containers,
network and anonymous volumes on exit; it never prunes images or volumes.

`python -I scripts/verification_status.py` exits 1 (with a `NOT VERIFIED:` line on stderr) while any
module is pending, so a release or CI step can use it as a gate. It currently exits 0.

## After a run

1. Add the flavor to the module in `tests/integration/VERIFIED.json`, with the date.
2. Run `python -I scripts/verification_status.py` and update the block above to match.
3. If the module was listed in the text block above, delete its line from that block. Then note the run under a `### Verified` heading in `CHANGELOG.md`, in the section of the version that ships it.

A new `tests/integration/test_*.py` must be added to `VERIFIED.json` (with the flavors that ran
it) or appear in the pending block above; `tests/test_verification_ledger.py` fails otherwise.
