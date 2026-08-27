# GitHub Email Scanner

Find every email address used in a GitHub account's **public** commit history — including commits merged into upstream/third-party repos.

Works as a GUI (just run it) or a CLI.

## What it scans

1. **Public profile fields** — flags a public display name or email if set
2. **Every public non-fork repo** — all commit author + committer identities
3. **Public forks** — only commits attributed to the account
4. **GitHub-wide commit search** — commits attributed to the account anywhere on GitHub, which catches merged PRs that carry your identity into upstream repos

Results are grouped into **non-GitHub emails** (the ones that identify you) and GitHub-privacy (`users.noreply.github.com`) / webflow addresses, with the names and repos each email appears in. Exportable to CSV.

## Usage

GUI: run `github-email-scanner.exe` (or `python scan.py`), paste a username or repo URL, click Scan.

CLI:

```bash
python scan.py <username>                     # scan an account
python scan.py --repo https://github.com/owner/repo   # scan one repo
python scan.py <username> --csv findings.csv  # export results
```

Optional: `--token` (or `GH_TOKEN` env var, or paste in the GUI) with any Personal Access Token — no scopes needed. Without a token you get GitHub's unauthenticated limit (60 requests/hour); with one, 5,000/hour.

## Building the exe

```bash
pip install pyinstaller
python -m PyInstaller --onefile --console --noconfirm --name github-email-scanner scan.py
```

## Notes

- Uses only GitHub's public REST API. No authentication required, and it cannot see anything that isn't already public.
- Commit author/committer metadata is chosen by whoever made the commit. If you're scanning yourself and find surprises, see GitHub's "Keep my email addresses private" setting and `git filter-repo`.
- Be respectful of rate limits and GitHub's Terms of Service.
