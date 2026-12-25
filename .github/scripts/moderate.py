"""Keep feedback issues safe to read.

A comment stays visible when the person who opened the issue or the AIRK team
wrote it, and when it does not ask readers to download and run code. Other
comments are hidden. An issue with such a command gets a label and a warning.

Usage: moderate.py comment <id>   or   moderate.py issue <number>
Needs GH_TOKEN, REPO (owner/name) and OWNER (the GitHub login to notify).
The text under review is only matched against patterns. It is never run,
printed or passed to a shell.
"""
import json
import os
import re
import sys
import unicodedata
import urllib.request

TEAM = {"OWNER", "MEMBER", "COLLABORATOR"}
LABEL = "unsafe-command"
NOTICES = {
    "unsafe": (
        "**Do not run commands from comments here.** {what} asked readers to download and run code. "
        "AIRK support never does that. Fixes come only in "
        "[official releases](https://github.com/iokaio/airk/releases).\n\n"
        "@{owner}, please check it. If it was harmless, you can make it visible again."),
    "other": (
        "Only the person who opened an issue and the AIRK team can comment on it, so a comment from "
        "someone else is hidden. This keeps harmful advice out. If you have the same problem, please "
        "[open your own issue](https://github.com/iokaio/airk-feedback/issues/new). It helps to know "
        "that more people see it."),
}
PATTERNS = [re.compile(p, re.I) for p in (
    r"\b(iex|invoke-expression)\b",
    r"scriptblock\]?\s*::\s*create",
    r"\bdownload(string|file|data)\s*\(",
    r"\bfrombase64string\b",
    r"\b(powershell|pwsh)(\.exe)?\b[^\n]*\s-e(c|nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}",
    r"\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n]*\|\s*(powershell|pwsh|cmd)\b",
    r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
    r"\b(ba|z|da|k)?sh\b[^\n]{0,20}(<\(|\$\()\s*(curl|wget)\b",
    r"\bbase64\s+(-d|--decode)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
    r"\bmshta(\.exe)?\s+[\"']?(https?|javascript|vbscript):",
    r"\bcertutil(\.exe)?\b[^\n]*-urlcache",
    r"\bbitsadmin(\.exe)?\b[^\n]*/transfer",
)]


def unsafe(text):
    """True when the text holds a command that fetches and runs code."""
    text = unicodedata.normalize("NFKC", text or "")
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    # PowerShell ignores a backtick inside a name, and cmd a caret.
    return any(p.search(t) for t in (text, re.sub(r"[`^]", "", text)) for p in PATTERNS)


def verdict(author, association, reporter, owner, text):
    """None to keep a comment, else the reason to hide it."""
    if association in TEAM or author.lower() == owner.lower():
        return None
    if unsafe(text):
        return "unsafe"
    return None if author.lower() == reporter.lower() else "other"


def call(path, data=None):
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        data=None if data is None else json.dumps(data).encode(),
        headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                 "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as reply:
        return json.loads(reply.read())


def notify_once(repo, number, kind, what=""):
    """Post each notice at most once in an issue."""
    mark = f"<!-- moderation:{kind} -->"
    for page in range(1, 11):
        found = call(f"repos/{repo}/issues/{number}/comments?per_page=100&page={page}")
        if any(mark in (c["body"] or "") and c["user"]["type"] == "Bot" for c in found):
            return
        if len(found) < 100:
            break
    body = NOTICES[kind].format(what=what, owner=os.environ["OWNER"])
    call(f"repos/{repo}/issues/{number}/comments", {"body": f"{mark}\n{body}"})


def hide(node_id, reason):
    reply = call("graphql", {
        "query": "mutation($id:ID!,$why:ReportedContentClassifiers!){minimizeComment(input:{subjectId:$id,"
                 "classifier:$why}){minimizedComment{isMinimized}}}",
        "variables": {"id": node_id, "why": "ABUSE" if reason == "unsafe" else "OFF_TOPIC"}})
    if reply.get("errors") or not reply["data"]["minimizeComment"]["minimizedComment"]["isMinimized"]:
        raise SystemExit("GitHub did not hide the comment.")


def main(kind, number):
    repo, owner, number = os.environ["REPO"], os.environ["OWNER"], int(number)
    if kind == "comment":
        comment = call(f"repos/{repo}/issues/comments/{number}")
        if comment["user"]["type"] == "Bot":
            return
        issue = int(comment["issue_url"].rsplit("/", 1)[1])
        reporter = call(f"repos/{repo}/issues/{issue}")["user"]["login"]
        reason = verdict(comment["user"]["login"], comment["author_association"], reporter, owner, comment["body"])
        if reason is None:
            print("Kept.")
            return
        hide(comment["node_id"], reason)
        notify_once(repo, issue, reason, "A comment that is now hidden")
        print(f"Hidden: {reason}.")
    elif kind == "issue":
        issue = call(f"repos/{repo}/issues/{number}")
        author = issue["user"]["login"]
        if verdict(author, issue["author_association"], author, owner, f"{issue['title']}\n{issue['body'] or ''}") is None:
            print("Kept.")
            return
        call(f"repos/{repo}/issues/{number}/labels", {"labels": [LABEL]})
        notify_once(repo, number, "unsafe", "This issue")
        print("Labeled.")
    else:
        raise SystemExit("unknown kind")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
