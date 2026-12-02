"""Turn Claude Code build chats into clean, readable chat files for the vault.

Keeps your messages, Claude's replies and a one-line note for each action.
Drops raw tool output and hides keys, tokens and passwords.
Output goes to the PRIVATE folder  ~/.secrets/project-vault-chats/  (never uploaded unlocked).
lock_and_push.py then locks those files with the master password.

Usage:  py -3.11 make_chats.py
"""
import json, re, sys
from pathlib import Path

HOME = Path.home()
PROJ = HOME / ".claude" / "projects"
OUT = HOME / ".secrets" / "project-vault-chats"

# chat file name -> (title, CLI session id)
CHATS = {
    "tally-supabase-setup": ("AIOS Tally and Supabase setup", "82208af6-8504-485d-ba73-48c8567f8cc5"),
    "tally-accounts-access": ("Tally accounts access", "6bd2ae02-0e58-4deb-9b04-c03a5ced5e26"),
    "tally-validation-layer": ("Tally validation layer review", "45214f60-c2ca-4c05-8c8f-a519d16d7577"),
    "whatsapp-agent": ("WhatsApp AI Accountant Agent", "934082f6-48d0-4498-872b-55490191fa9c"),
    "shivaah-dashboard": ("Shivaah accounts dashboard", "f7bee306-390a-4d15-9de5-7bd25624afa9"),
    "tally-mcp": ("Tally MCP", "90e80755-7e95-4e99-8e39-f578d7166b5d"),
    "tally-data-extraction": ("Tally data extraction and features", "4385dfec-48bc-4648-bf7e-28b9eff6df7e"),
    "tally-mcp-bank-tools": ("Tally MCP bank posting tools", "218f57a7-95c5-483e-bb36-fdba4bcfb72b"),
    "tally-mcp-narration-fix": ("Tally MCP narration tag fix", "6ffa8db7-5a48-40ae-8f6c-8d7a72b81f76"),
}

# ---------- secret hiding ----------
PATTERNS = [
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",          # JWT (Supabase anon/service keys)
    r"sk-or-v1-[A-Za-z0-9]{20,}", r"\bsk-[A-Za-z0-9_-]{20,}",                  # OpenRouter / API keys
    r"\bgh[pousr]_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{20,}",          # GitHub tokens
    r"\bsbp_[A-Za-z0-9]{20,}", r"\bsb_(?:secret|publishable)_[A-Za-z0-9_-]{10,}",  # Supabase tokens
    r"\bAKIA[0-9A-Z]{16}\b", r"\bAIza[0-9A-Za-z_-]{30,}",
    r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}",
    r"(?i)(postgres(?:ql)?://[^:/\s]+:)[^@\s]+(@)",                            # password inside DB URL
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|service_role_key|anon_key|access_key|auth)[\"']?\s*[:=]\s*[\"']?)([^\s\"',;}{]{6,})",
    r"\b[A-Fa-f0-9]{48,}\b", r"\b[A-Za-z0-9+/_-]{60,}={0,2}",                 # very long random strings
]
RX = [re.compile(p) for p in PATTERNS]


def known_secrets():
    """Exact secret values from the private key files, so they are hidden even if no pattern matches."""
    vals = set()
    files = [Path(r"C:\Users\anjal\Downloads\KEYS-PRIVATE\keys.json"), Path(r"C:\Users\anjal\Downloads\new_pc_setup.json")]
    files += list((HOME / ".secrets").glob("*.txt"))
    def walk(v):
        if isinstance(v, dict):
            for x in v.values(): walk(x)
        elif isinstance(v, list):
            for x in v: walk(x)
        elif isinstance(v, str):
            s = v.strip()
            if len(s) >= 10 and " " not in s and "@" not in s and not s.startswith(("http", "C:", "/", "\\")):
                vals.add(s)
    for f in files:
        if not f.exists():
            continue
        txt = f.read_text(encoding="utf-8", errors="ignore")
        try:
            walk(json.loads(txt))
        except Exception:
            walk(txt.strip())
    return sorted(vals, key=len, reverse=True)


SECRETS = known_secrets()


def scrub(s: str) -> str:
    for v in SECRETS:
        if v in s:
            s = s.replace(v, "[hidden]")
    for rx in RX:
        if rx.groups == 2:
            s = rx.sub(lambda m: m.group(1) + "[hidden]" + (m.group(2) if m.group(2) == "@" else ""), s)
        else:
            s = rx.sub("[hidden]", s)
    return s


# ---------- transcript reading ----------
NOISE = ("<system-reminder>", "<command-name>", "<local-command", "<task-notification>", "[Request interrupted",
         "Caveat: The messages below", "<command-message>", "<agent-message")


def clean_user_text(t: str) -> str:
    t = re.sub(r"<system-reminder>.*?</system-reminder>", "", t, flags=re.S)
    t = re.sub(r"<(pasted_content)[^>]*>(.*?)</\1[^>]*>", lambda m: "[pasted] " + m.group(2)[:1500], t, flags=re.S)
    return t.strip()


def tool_line(b):
    name = b.get("name", "tool")
    i = b.get("input") or {}
    if name.startswith("mcp__"):
        name = name.split("__")[-1]
    what = i.get("description") or i.get("file_path") or i.get("path") or i.get("pattern") or i.get("url") or i.get("query") or ""
    if isinstance(what, (dict, list)):
        what = ""
    return f"{name}: {str(what)[:160]}".rstrip(": ")


def convert(path: Path):
    msgs = []
    for line in path.open(encoding="utf-8", errors="ignore"):
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("isSidechain") or e.get("isMeta") or e.get("isCompactSummary") or e.get("type") not in ("user", "assistant"):
            continue
        ts = (e.get("timestamp") or "")[:16]
        c = (e.get("message") or {}).get("content")
        blocks = [{"type": "text", "text": c}] if isinstance(c, str) else (c or [])
        for b in blocks:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text":
                t = b.get("text") or ""
                if e["type"] == "user":
                    if t.lstrip().startswith(NOISE):
                        continue
                    t = clean_user_text(t)
                    if t:
                        msgs.append({"r": "u", "ts": ts, "x": scrub(t)})
                elif t.strip():
                    msgs.append({"r": "a", "ts": ts, "x": scrub(t.strip())})
            elif b.get("type") == "tool_use" and e["type"] == "assistant":
                msgs.append({"r": "t", "ts": ts, "x": scrub(tool_line(b))})
    # merge runs of tool lines to keep it readable
    out = []
    for m in msgs:
        if m["r"] == "t" and out and out[-1]["r"] == "t":
            out[-1]["x"] += "\n" + m["x"]
        else:
            out.append(m)
    return out


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for key, (title, sid) in CHATS.items():
        hits = list(PROJ.glob(f"*/{sid}.jsonl"))
        if not hits:
            print(f"  MISSING  {title}")
            continue
        msgs = convert(hits[0])
        dates = [m["ts"] for m in msgs if m["ts"]]
        doc = {"title": title, "from": dates[0] if dates else "", "to": dates[-1] if dates else "", "msgs": msgs}
        (OUT / f"{key}.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        n = {r: sum(1 for m in msgs if m["r"] == r) for r in "uat"}
        print(f"  {title}: {n['u']} of your messages, {n['a']} replies, {n['t']} action groups "
              f"({(OUT / f'{key}.json').stat().st_size // 1024} KB)")
    print(f"Done -> {OUT}")


if __name__ == "__main__":
    main()
