# Threat Model

This document states what FIMS protects, against whom, how, and what remains possible.
It complements [SECURITY.md](SECURITY.md) (the baseline), [DASHBOARD.md](DASHBOARD.md)
(the web interface) and [TESTING.md](TESTING.md) (the tests that check each measure).

FIMS is a detection tool. It does not prevent changes, and it cannot prove who made one.

## Assets

| Asset | Why it matters |
|---|---|
| Integrity of the monitored files | What FIMS exists to watch |
| The baseline | Defines "unchanged"; a forged baseline hides every change |
| The signing keys and the trust record | Whoever holds them can approve any baseline |
| The latest verification | The dashboard and reports trust it |
| Events, log and reports | The record of what happened; evidence |
| The dashboard password and sessions | Give access to settings and to the history |
| The configuration | Decides what is monitored; narrowing it hides changes |
| Paths and hashes in the outputs | Reveal the structure of the monitored system |

## Actors

| Actor | Assumed capabilities | In scope |
|---|---|---|
| Accidental change (user, update, faulty program) | Writes monitored files | Yes |
| Local attacker with the user's file permissions, but not the key | Writes monitored files, the baseline, the configuration, the log and database; runs programs | Yes, except where noted |
| Ransomware running as the user | Encrypts and renames many files quickly | Detection only |
| A web page open in the user's browser | Sends requests to 127.0.0.1; DNS rebinding | Yes |
| Another local program that connects to the dashboard port | Guesses passwords; sends crafted requests | Yes |
| Attacker who can read the key directory | Everything above, plus forging baselines | No (see residual risks) |
| Administrator, kernel-level or physical attacker | Can change FIMS, Python or the operating system | No |
| Remote network attacker | Only if the computer is already compromised; the dashboard listens on 127.0.0.1 only | Indirectly |

## Trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted
        F[Monitored files<br>and their names]
        C[config.json]
        BR[Browser requests]
        N[File system notifications]
    end
    subgraph Project folder[Project folder: writable by the user]
        B[baselines/]
        R[reports/]
        L[logs/: log, database, status]
    end
    subgraph Key[Key directory: outside the project]
        K[keys, trust record,<br>password hash]
    end
    F --> FIMS((FIMS))
    C --> FIMS
    BR --> FIMS
    N --> FIMS
    FIMS <--> B
    FIMS <--> R
    FIMS <--> L
    FIMS <--> K
```

Everything that crosses into FIMS is validated: file names, configuration, baseline,
verification and status documents, database rows, form fields and query parameters.
Files in `baselines/` and `reports/latest_verification.json` are authenticated with the
key; the rest of the project folder is not.

## Threats and mitigations (STRIDE)

| # | Threat | Category | Mitigation | Test or evidence |
|---|---|---|---|---|
| T1 | Modify a monitored file and hope it goes unnoticed | Tampering | SHA-256 of the full content; real-time notifications; complete scan every 5 minutes; content change without a new modification time is HIGH | `test_comparison.py`, `test_monitoring.py`, `test_detection.py` |
| T2 | Edit the baseline to include the change | Tampering | HMAC-SHA256 over the whole document, key outside the project, constant-time comparison | `test_trusted_baseline.py::test_forged_baseline_is_detected`, `test_every_field_is_authenticated`, `test_comparison_takes_constant_time` |
| T3 | Put back an older, authentic baseline | Tampering | The trust record stores the approved version; older ones are refused | `test_old_authentic_baseline_is_refused`, `test_archived_versions_cannot_be_swapped` |
| T4 | Remove the signature so the baseline looks like 1.x | Tampering | Unsigned baselines are refused once a trust record exists | `test_removing_the_authentication_is_refused` |
| T5 | Delete the baseline | Denial | Noticed and reported, because the trust record remains | `test_deleting_the_baseline_is_noticed` |
| T6 | Forge `latest_verification.json` so the dashboard shows "no differences" | Spoofing | The verification is signed with the same key | `test_forged_verification_is_not_reported`, `test_dashboard.py::test_forged_verification` |
| T7 | Point the configuration at another baseline or narrow the scope | Tampering | The baseline records its scope; a different scope is refused; the trust record is bound to the project | `test_configuration_cannot_point_to_another_baseline`, `test_verify_refuses_a_changed_scope`, `test_baseline_of_another_project_is_refused` |
| T8 | Hide a file behind a link or junction, or redirect the scan | Tampering | Links are recorded but never followed, also a root replaced by a link; files swapped while being read are errors | `test_scanner.py` (links, swaps), `test_event_handler.py` |
| T9 | Crafted file names that forge report lines or inject into SQL, HTML or templates | Tampering | Control characters escaped in text output; parameterized SQL; LIKE escaping; Jinja2 autoescaping; no inline scripts | `test_reporter.py`, `test_database.py::test_search_text_is_only_text`, `test_dashboard.py::test_hostile_names_are_only_text`, `test_security.py` |
| T10 | Malformed or huge JSON (configuration, baseline, trust record, status) | Denial | Strict validation; recursion and type errors become clear messages | `test_config_loader.py`, `test_baseline.py`, `test_trusted_baseline.py::test_malformed_trust_record`, measured with 200,000 nested arrays |
| T11 | Flood of changes to overload the monitor or hide a change | Denial | Bounded queue; on overflow a complete scan replaces the lost notifications; event `MONITORING_INTERRUPTED` | `test_event_queue.py`, `test_monitoring.py`, TESTING.md (bursts) |
| T12 | Ransomware encrypting and renaming files | Tampering | `mass-rename` (CRITICAL) and `mass-change` (HIGH) sequences | `test_detection.py`, `test_main.py::test_verify_recognizes_a_mass_rename` |
| T13 | Stop or blind the monitor before changing files | Denial | Status file reveals an unexpected stop; `monitoring-blind` HIGH; changes then found by the startup scan are flagged `change-after-protection-failure` | `test_monitoring.py` |
| T14 | Delete events from the database or log | Repudiation | **Not prevented** (see residual risks); the log and database are separate copies; backups and retention are documented | DATABASE.md |
| T15 | Read the key from reports, logs or error messages | Information disclosure | Keys never printed; key directory path replaced by `<key directory>` in summaries; malformed key errors do not show the key | `test_secret_never_appears_in_output_or_project_files`, `test_error_about_a_malformed_key_does_not_show_it`, `test_summary.py` |
| T16 | File contents leaking into outputs | Information disclosure | Only hashes and metadata are stored | `test_security.py::test_file_content_never_leaves_the_file` |
| T17 | A web page sends requests to the dashboard (CSRF) | Spoofing | Synchronizer token on every form, SameSite=Strict cookie, no state change on GET | `test_dashboard.py::test_forms_of_other_sites_are_refused`, `test_actions_cannot_be_started_by_a_link` |
| T18 | DNS rebinding: a web page under another host name reaches 127.0.0.1 | Spoofing | Only `127.0.0.1` and `localhost` host names are served | `test_other_host_names_are_refused` |
| T19 | Guessing the dashboard password | Spoofing | scrypt (32 MiB); pause after 5 failures, doubling up to 15 minutes; each pause is a HIGH event | `test_repeated_wrong_passwords`, `test_delay_grows_and_ends` |
| T20 | Stealing or fixing a session | Elevation | New session ID at login; HttpOnly cookie; sessions kept in memory and ended by logout, idle time, 8 hours, a new password or a restart | `test_cookie_changes_at_login`, `test_sessions_end` |
| T21 | Using the dashboard to read arbitrary files | Information disclosure | Reports are chosen from a list by an exact name pattern; no path parameter exists | `test_other_files_cannot_be_read`, `test_link_in_the_report_directory_is_ignored` |
| T22 | Using the dashboard to monitor or approve arbitrary locations | Elevation | New directories only inside `allowed_roots` (checked before resolving, to avoid UNC lookups); approving a baseline is not possible in the dashboard; settings need the password again and are recorded as events | `test_dashboard.py` settings tests |
| T23 | Clickjacking, script injection, external content | Tampering | CSP without inline code, `X-Frame-Options: DENY`, local Chart.js with checked hash | `test_headers`, `test_no_inline_code` |
| T24 | Passwords written to logs or files | Information disclosure | Only the scrypt hash is stored, in the key directory | `test_security.py::test_passwords_are_never_written` |
| T25 | Two processes approving at once, or reading while approving | Tampering | File locks; atomic replacement; interrupted approvals complete or roll back | `test_only_one_of_two_simultaneous_creations_succeeds`, `test_interrupted_approval_leaves_a_valid_baseline`, `test_reading_while_approving_never_fails` |

## Residual risks

These are accepted, and stated wherever they matter:

1. **The key is a file.** Any program running as the user, an administrator, or someone
   with the disk can read it and then forge a baseline. Mitigations: a separate account,
   a removable key directory, an offline copy ([SECURITY.md](SECURITY.md)).
2. **Events, log, status and reports are not authenticated.** A local attacker can delete
   or alter the history. Ship the log to another system if the history must be
   trustworthy.
3. **FIMS itself can be replaced.** An attacker who can write the project folder can
   change the code. Install it where ordinary programs cannot write, or verify it.
4. **A change between two scans while the monitor is stopped is found later, not
   prevented**, and a file changed and restored while the monitor is stopped is not seen.
5. **Detection rules are heuristics.** Extensions, thresholds and time windows can be
   evaded by an attacker who knows them (for example by changing 49 files a minute), and
   legitimate updates cause alerts.
6. **The dashboard trusts every local program that knows the password.** It is not
   designed to be exposed on a network; doing so through a proxy is unsupported.
7. **Not tested on Linux or macOS**, where permissions, links and notifications differ.

## Out of scope

Administrator-, kernel- or firmware-level attackers; attackers who can read the key;
memory-only malware; changes to files outside the monitored directories; network
monitoring; prevention or rollback of changes; attribution of a change to a person.
