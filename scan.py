"""GitHub Email Scanner — find every email used in a GitHub account's public commits.

Scans:
  1. Profile fields (name, email, location, blog...) if publicly filled
  2. Every public non-fork repo: all commit author + committer identities
  3. Public forks: only commits attributed to the account
  4. GitHub-wide commit search for commits attributed to the account
     (catches merged PRs in upstream/third-party repos)

Use: python scan.py <username>            (CLI)
     python scan.py --repo <owner/repo>   (single repo)
     python scan.py                       (GUI)
"""
import argparse
import csv
import json
import queue
import sys
import threading
import time
import urllib.parse
import urllib.request
import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext

API = "https://api.github.com"


def gh(path, token=None, params=None):
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "github-email-scanner",
    })
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RuntimeError(f"Not found: {path} (does it exist / is it public?)")
        if exc.code in (403, 429):
            raise RuntimeError("GitHub API rate limit hit. Paste a Personal Access Token "
                               "(github.com/settings/tokens, no scopes needed) and rescan.")
        raise RuntimeError(f"GitHub API error {exc.code} on {path}")


def gh_paginate(path, token, params=None, log=None, max_pages=100):
    page = 1
    while True:
        p = {"per_page": 100, "page": page, **(params or {})}
        data = gh(path, token, p)
        items = data.get("items") if isinstance(data, dict) else data  # search API wraps in {"items": [...]}
        if not items:
            break
        yield from items
        if len(items) < 100 or page >= max_pages:
            break
        page += 1
        if log and page % 3 == 0:
            log(f"    ...page {page}")


def classify(email):
    e = email.lower()
    if "users.noreply.github.com" in e:
        return "github-privacy"
    if e.endswith("@github.com"):
        return "github-webflow"
    return "EMAIL USED"


def scan_user(username, token, log):
    username = username.strip()
    profile = gh(f"/users/{urllib.parse.quote(username)}", token)
    log(f"Profile: {profile.get('login')} — public fields: " + ", ".join(
        f"{k}={profile[k]}" for k in ("name", "company", "location", "blog", "twitter_username")
        if profile.get(k)) or "(none beyond username)")
    if profile.get("email"):
        log(f"  !! profile has a PUBLIC email: {profile['email']}")
    if profile.get("name"):
        log(f"  !! profile has a public display name: {profile['name']}")

    repos = list(gh_paginate(f"/users/{urllib.parse.quote(username)}/repos", token))
    log(f"Public repos: {len(repos)}")

    findings = {}  # email -> {names:set, repos:set, kinds:set}

    def record(email, name, repo, kind):
        entry = findings.setdefault(email, {"names": set(), "repos": set(), "kinds": set()})
        if name:
            entry["names"].add(name)
        entry["repos"].add(repo)
        entry["kinds"].add(kind)

    for repo in repos:
        full = repo["full_name"]
        fork = repo.get("fork")
        path = f"/repos/{full}/commits"
        params = {"author": username} if fork else None
        label = "fork, account commits only" if fork else "full history"
        log(f"  {full} ({label})")
        count = 0
        for c in gh_paginate(path, token, params, log):
            for role in ("author", "committer"):
                who = c.get("commit", {}).get(role) or {}
                if who.get("email"):
                    record(who["email"], who.get("name"), full, role)
                    count += 1
        if count == 0:
            log("    (no commits)")

    log("GitHub-wide search for commits attributed to this account (catches merged upstream PRs)...")
    try:
        for c in gh_paginate("/search/commits", token,
                             {"q": f"author:{username}"}, log, max_pages=10):
            repo_full = (c.get("repository") or {}).get("full_name", "?")
            who = c.get("commit", {}).get("author") or {}
            if who.get("email"):
                record(who["email"], who.get("name"), repo_full + " (search)", "author")
    except RuntimeError as exc:
        log(f"  search step skipped: {exc}")

    return profile, repos, findings


def scan_repo(repo_input, token, log):
    m = __import__("re").search(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", repo_input)
    full = f"{m.group(1)}/{m.group(2).removesuffix('.git')}" if m else repo_input.strip("/")
    log(f"Scanning repo {full}")
    findings = {}
    for c in gh_paginate(f"/repos/{full}/commits", token, None, log):
        for role in ("author", "committer"):
            who = c.get("commit", {}).get(role) or {}
            if who.get("email"):
                entry = findings.setdefault(who["email"], {"names": set(), "repos": set(), "kinds": set()})
                if who.get("name"):
                    entry["names"].add(who["name"])
                entry["repos"].add(full)
                entry["kinds"].add(role)
    return findings


def render(findings):
    lines = []
    personal = {e: v for e, v in findings.items() if classify(e) == "EMAIL USED"}
    gh_priv = {e: v for e, v in findings.items() if classify(e) != "EMAIL USED"}
    lines.append(f"Distinct identities found: {len(findings)} "
                 f"({len(personal)} non-GitHub email(s), {len(gh_priv)} GitHub-privacy email(s))")
    lines.append("")
    if personal:
        lines.append("=== NON-GITHUB EMAILS (the interesting ones) ===")
        for email, v in sorted(personal.items(), key=lambda kv: -len(kv[1]["repos"])):
            lines.append(f"  {email}")
            for n in sorted(v["names"]):
                lines.append(f"      name: {n}")
            lines.append(f"      repos ({len(v['repos'])}): {', '.join(sorted(v['repos']))}")
        lines.append("")
    lines.append("=== GITHUB-PRIVACY / WEBFLOW EMAILS ===")
    for email, v in sorted(gh_priv.items()):
        lines.append(f"  {email}  (names: {', '.join(sorted(v['names'])) or 'n/a'})")
    return "\n".join(lines)


def to_rows(findings):
    rows = []
    for email, v in findings.items():
        for name in sorted(v["names"]) or [""]:
            for repo in sorted(v["repos"]):
                rows.append([email, classify(email), name, repo, ", ".join(sorted(v["kinds"]))])
    return rows


# ---------------- CLI ----------------

def cli_main(argv):
    ap = argparse.ArgumentParser(description="Scan a GitHub account or repo for emails used in commits.")
    ap.add_argument("username", nargs="?", help="GitHub username to scan")
    ap.add_argument("--repo", help="single repo (URL or owner/name)")
    ap.add_argument("--token", help="GitHub PAT (optional; raises rate limits)")
    ap.add_argument("--csv", help="write findings to this CSV path")
    args = ap.parse_args(argv)
    token = args.token or __import__("os").environ.get("GH_TOKEN") or __import__("os").environ.get("GITHUB_TOKEN")
    if not args.username and not args.repo:
        ap.error("give a username or --repo")
    if args.repo:
        findings = scan_repo(args.repo, token, print)
    else:
        _, _, findings = scan_user(args.username, token, print)
    print()
    print(render(findings))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["email", "classification", "name", "repo", "roles"])
            w.writerows(to_rows(findings))
        print(f"\nCSV written: {args.csv}")


# ---------------- GUI ----------------

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("GitHub Email Scanner")
        self.geometry("720x620")
        self.minsize(560, 480)
        self.busy = False
        self.findings = {}
        self.q = queue.Queue()

        top = ttk.Frame(self)
        top.pack(fill="x", padx=10, pady=(10, 4))
        ttk.Label(top, text="GitHub username or repo URL:").pack(anchor="w")
        row = ttk.Frame(top)
        row.pack(fill="x")
        self.target = tk.StringVar()
        ttk.Entry(row, textvariable=self.target).pack(side="left", fill="x", expand=True)
        self.go = ttk.Button(row, text="Scan", command=self.start)
        self.go.pack(side="left", padx=(8, 0))

        row2 = ttk.Frame(self)
        row2.pack(fill="x", padx=10)
        ttk.Label(row2, text="PAT (optional, for rate limits):").pack(side="left")
        self.token = tk.StringVar()
        ttk.Entry(row2, textvariable=self.token, show="•", width=28).pack(side="left", padx=(6, 0))
        self.csv_btn = ttk.Button(row2, text="Save CSV…", command=self.save_csv, state="disabled")
        self.csv_btn.pack(side="right")

        ttk.Label(self, text="Findings:").pack(anchor="w", padx=10, pady=(10, 0))
        self.out = scrolledtext.ScrolledText(self, wrap="word", state="disabled", font=("Consolas", 9))
        self.out.pack(fill="both", expand=True, padx=10)

        ttk.Label(self, text="Log:").pack(anchor="w", padx=10, pady=(8, 0))
        self.logbox = scrolledtext.ScrolledText(self, height=8, wrap="word", state="disabled")
        self.logbox.pack(fill="x", padx=10, pady=(0, 10))
        self.logbox.tag_config("err", foreground="#b3261e")

        self.after(100, self.poll)

    def log(self, text, tag=""):
        self.q.put(("log", text, tag))

    def start(self):
        if self.busy:
            return
        target = self.target.get().strip()
        if not target:
            return
        self.busy = True
        self.findings = {}
        self.go.config(state="disabled")
        self.csv_btn.config(state="disabled")
        self.out.config(state="normal")
        self.out.delete("1.0", "end")
        self.out.config(state="disabled")
        self._log("Scanning…")
        threading.Thread(target=self._worker, args=(target, self.token.get().strip() or None),
                         daemon=True).start()

    def _worker(self, target, token):
        try:
            if "github.com" in target or target.count("/") == 1:
                self.findings = scan_repo(target, token, lambda t: self.log(t))
            else:
                _, _, self.findings = scan_user(target, token, lambda t: self.log(t))
            self.q.put(("result", render(self.findings), None))
            self.log("Done.")
        except Exception as exc:
            self.log(str(exc), "err")
        finally:
            self.q.put(("done", None, None))

    def _log(self, text, tag=""):
        self.logbox.config(state="normal")
        self.logbox.insert("end", text + "\n", tag)
        self.logbox.see("end")
        self.logbox.config(state="disabled")

    def poll(self):
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "log":
                    self._log(item[1], item[2])
                elif item[0] == "result":
                    self.out.config(state="normal")
                    self.out.delete("1.0", "end")
                    self.out.insert("1.0", item[1])
                    self.out.config(state="disabled")
                elif item[0] == "done":
                    self.busy = False
                    self.go.config(state="normal")
                    if self.findings:
                        self.csv_btn.config(state="normal")
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def save_csv(self):
        if not self.findings:
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            initialfile="github-emails.csv",
                                            filetypes=[("CSV files", "*.csv")])
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["email", "classification", "name", "repo", "roles"])
            w.writerows(to_rows(self.findings))
        self._log(f"Saved {len(self.findings)} identities to {path}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        cli_main(sys.argv[1:])
    else:
        App().mainloop()
