# Security: How the Baseline Is Protected

FIMS detects changes by comparing files with a baseline, so an attacker who can also
change the baseline can hide. FIMS 2.0 therefore authenticates it. This document
explains how, and what this cannot prevent.

## What is protected

| Attack | Result |
|---|---|
| Changing any value in `baseline.json` | Refused, `BASELINE_TAMPERED` |
| Putting back an older baseline that FIMS signed itself | Refused, `BASELINE_TAMPERED` |
| Replacing it with an unsigned FIMS 1.x baseline | Refused, `BASELINE_TAMPERED` |
| Using a baseline from another project | Refused |
| Pointing `baseline_directory` to another baseline | Refused |
| Deleting or damaging the baseline | Refused, `BASELINE_VERIFICATION_FAILED` |
| Changing the stored result of `verify` | `report` refuses it |
| Changing an archived baseline | `history` shows it |

"Refused" means that the command ends with code 2 and logs the event. A running monitor
reports the event and continues with the baseline it has in memory.

## How it works

`baseline` signs the content with HMAC-SHA256 and a random 256-bit key. The key is
created the first time, and tags are compared in constant time.

A tag alone would not reveal that an *old* baseline was put back, because its tag is
valid. FIMS therefore numbers the baselines and records the approved number next to the
key. This trust record belongs to the location of the configuration file, not to its
content, so editing the configuration does not escape it.

The key and the record are stored outside the project:

| System | Directory |
|---|---|
| Windows | `%LOCALAPPDATA%\FIMS` |
| Linux | `$XDG_DATA_HOME/fims`, or `~/.local/share/fims` |
| Any | The directory named by the `FIMS_KEY_DIRECTORY` environment variable |

FIMS creates the directory so that only your account, administrators and the system can
open it. It refuses a directory inside the project or a monitored directory. If you
create the directory yourself, on Windows you must restrict its access yourself: FIMS
checks existing permissions only on Linux.

## What it does not prevent

**An attacker who has the key can forge a baseline, and FIMS will accept it.** The key is
a file, protected only by its permissions. These can read it:

- any program that runs under your account;
- administrators and the system;
- anyone with access to an unencrypted disk or backup.

An attacker with that access could also replace FIMS itself. To put the key further out
of reach, use one or more of these measures:

- Run FIMS under a separate account, so that other programs cannot read its key.
- Set `FIMS_KEY_DIRECTORY` to a removable drive, connected only to approve or verify. FIMS
  must be able to write there. An attacker who is active while it is connected can still
  read the key.
- Keep a copy of the key directory offline, and compare it if you suspect tampering.

Other limits:

- HMAC proves that a baseline is the one you approved, not that the files were clean when
  you approved it. Create the first baseline from a trusted state.
- The log file, the event database, the monitor status and generated reports are not
  authenticated.
- The dashboard has its own protections and limits, described in
  [DASHBOARD.md](DASHBOARD.md).
- If the key directory is deleted, FIMS cannot tell a baseline from a forged one.
- If only the trust record *and* a signed baseline are deleted, the project looks new.

## Approving changes

`baseline --overwrite` first lists every change that the new baseline would accept,
including changes to the monitored directories. In a terminal it then asks for
confirmation; `--yes` skips the question. In a script it does not ask, as in FIMS 1.x.

This protects against mistakes. The actual authorization is access to the key.

If the existing baseline cannot be trusted, `--overwrite` refuses. Check the monitored
files by other means, for example against a backup, and then use `--replace-untrusted`.
FIMS keeps the rejected file in `baselines/history/` as evidence.

## Key rotation

```powershell
python -m src.main key show
python -m src.main key rotate
```

`key rotate` creates a new key and signs the current baseline again. Do this when someone
who had access leaves, or if the key may have been copied. In the second case, also check
the monitored files: the old key could have been used before the rotation.

Older keys are kept, because `history` needs them. They are not accepted for the current
baseline. After a rotation, run `verify` again before `report`.

## Moving to another folder or computer

The trust record belongs to one location, so FIMS refuses the baseline after a move.
Run `verify` in the old location, move the project, and then run
`baseline --replace-untrusted`.

## Upgrading from FIMS 1.x

An unsigned baseline still works, with a warning, until you run `baseline --overwrite`.
After that, unsigned baselines are refused.
