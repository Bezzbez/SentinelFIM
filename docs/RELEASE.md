# Release Checklist

FIMS is published at <https://github.com/Bezzbez/SentinelFIM>. Follow these steps before
each push and release; the owner decides when to commit, tag and push.

## Before each push

1. **Commit e-mail.** Every commit shows its author's e-mail address publicly. To keep
   yours private, enable "Keep my email addresses private" in GitHub's e-mail settings
   and use the address it gives you:
   `git config user.email "<id>+<user>@users.noreply.github.com"`.
2. **Check what would be published.** `git status --short --ignored` lists what Git
   includes and ignores. `.gitignore` already excludes the virtual environment, keys
   (`trust-*.json`, `dashboard-*.json`, `*.key`, `*.pem`, `.env`), databases, logs,
   reports, baselines and monitored content other than the two demonstration files.
   Signing keys live outside the project, in `%LOCALAPPDATA%\FIMS`, and never belong in
   the repository.
3. **Run the checks:** `python -m pytest`, `python -m pyflakes src tests`,
   `python -m pycodestyle src tests`.

## Publishing

```powershell
git add .
git diff --cached --stat               # review what will be published
git commit -m "Describe the change"
git push origin main
```

When the **tests** workflow has passed for that commit, tag the release:

```powershell
git tag -a v2.0.0 -m "FIMS 2.0"
git push origin v2.0.0
```

Then, on GitHub:

- Create a release from the tag `v2.0.0`, with the highlights from the README.
- Add topics such as `file-integrity-monitoring`, `security`, `python`, `flask`,
  `blue-team`.
- Check every run of the **tests** workflow (`.github/workflows/tests.yml`). It runs the
  suite on Windows and Ubuntu with Python 3.12 and 3.14. Failures should be fixed, not
  hidden.
- Enable Dependabot alerts and secret scanning in the repository settings.

## Later

Docker, a systemd unit and a Windows service are possible extensions (section 14 of the
project brief); none is needed for the current local, single-user design.
