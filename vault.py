"""Project vault command-line tool.

Lets Claude (or you) read and change the vault with an access token made in the vault page.
The token lives in  ~/.secrets/project-vault-token.txt  - never in chat, never in git.

  py -3.11 vault.py login                    paste a token (from the page: gear -> Create token)
  py -3.11 vault.py logout                   forget the token on this PC
  py -3.11 vault.py list                     all projects and accounts
  py -3.11 vault.py show <name|id> [--reveal]   one item as JSON (passwords hidden unless --reveal)
  py -3.11 vault.py put <file.json>          add or replace an item (matched by "id", else by name)
  py -3.11 vault.py set-password <name|id> <login label or user>   type a password (hidden input)
  py -3.11 vault.py add-chat <name|id> "<title>" <chat-key|pdf-path> [claude://link]
                                             lock a cleaned chat (~/.secrets/project-vault-chats/<key>.json)
                                             or a PDF and attach it to the item
  py -3.11 vault.py upgrade                  one time: switch the vault to master password + tokens
                                             (asks for the master password)

Every change pulls the latest vault first, then commits and pushes.
Deleting items is only done in the vault page.
"""
import base64, datetime, getpass, hashlib, json, os, re, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
SECRETS = Path.home() / ".secrets"
TOKEN_FILE = SECRETS / "project-vault-token.txt"
CHAT_SRC = SECRETS / "project-vault-chats"
OUT = HERE / "vault.enc.json"
CHAT_OUT = HERE / "chats"
ITER = 600_000

b64 = lambda b: base64.b64encode(b).decode()
ub64 = base64.b64decode


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def master_kek(pw, salt, iters):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters).derive(pw.encode())


def token_kek(secret: bytes):
    return hashlib.sha256(b"project-vault-token:" + secret).digest()


def seal(key, plain: bytes):
    iv = os.urandom(12)
    return {"iv": b64(iv), "ct": b64(AESGCM(key).encrypt(iv, plain, None))}


def unseal(key, box):
    return AESGCM(key).decrypt(ub64(box["iv"]), ub64(box["ct"]), None)


def parse_token(tok):
    m = re.fullmatch(r"pvt_([0-9a-f]{8})_([A-Za-z0-9_-]{40,})", tok.strip())
    if not m:
        sys.exit("That doesn't look like a vault token (it starts with pvt_).")
    return m.group(1), base64.urlsafe_b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4))


def git(*a):
    subprocess.run(["git", "-C", str(HERE), *a], check=True)


def pull():
    git("pull", "-q", "--rebase", "--autostash")


def push(msg, paths):
    git("add", "-A", *paths)
    if subprocess.run(["git", "-C", str(HERE), "diff", "--cached", "--quiet"]).returncode == 0:
        print("No change.")
        return
    git("commit", "-q", "-m", msg + " (vault cli)")
    git("push", "-q")
    print("Saved and published.")


# ---------- open / save with a token ----------
def open_with_token():
    if not TOKEN_FILE.exists():
        sys.exit("Not logged in. Run:  py -3.11 vault.py login")
    tid, secret = parse_token(TOKEN_FILE.read_text().strip())
    pull()
    blob = json.loads(OUT.read_text(encoding="utf-8"))
    if blob.get("v") != 2:
        sys.exit("The vault hasn't been upgraded for tokens yet. Run:  py -3.11 vault.py upgrade")
    t = next((t for t in blob.get("tokens", []) if t["id"] == tid), None)
    if not t:
        sys.exit("This token was revoked or doesn't belong to this vault. Make a new one in the vault page.")
    try:
        dek = unseal(token_kek(secret), t["wrap"])
    except Exception:
        sys.exit("Token doesn't match. Make a new one in the vault page.")
    vault = json.loads(unseal(dek, blob))
    return blob, dek, vault


def save(blob, dek, vault, msg, extra_paths=()):
    blob.update(seal(dek, json.dumps(vault, ensure_ascii=False).encode()))
    blob["updated"] = now_utc()
    OUT.write_text(json.dumps(blob), encoding="utf-8")
    push(msg, ["vault.enc.json", *extra_paths])


def find(vault, key):
    k = key.lower()
    hits = [it for it in vault["items"] if it["id"].lower() == k] or \
           [it for it in vault["items"] if it["n"].lower() == k] or \
           [it for it in vault["items"] if k in it["n"].lower()]
    if not hits:
        sys.exit(f"No item matches {key!r}. Try:  py -3.11 vault.py list")
    if len(hits) > 1:
        sys.exit("More than one match: " + ", ".join(f"{h['n']} ({h['id']})" for h in hits))
    return hits[0]


def lock_file(raw: bytes, name: str):
    """Lock one chat/PDF with its own key; return the key (base64)."""
    CHAT_OUT.mkdir(exist_ok=True)
    ck = os.urandom(32)
    iv = os.urandom(12)
    (CHAT_OUT / f"{name}.bin").write_bytes(iv + AESGCM(ck).encrypt(iv, raw, None))
    return b64(ck)


# ---------- commands ----------
def cmd_login(_):
    tok = getpass.getpass("Paste the vault token (hidden): ").strip()
    parse_token(tok)
    SECRETS.mkdir(exist_ok=True)
    TOKEN_FILE.write_text(tok)
    _, _, vault = open_with_token()
    print(f"Logged in. The vault has {len(vault['items'])} items.")


def cmd_logout(_):
    TOKEN_FILE.unlink(missing_ok=True)
    print("Token removed from this PC.")


def cmd_list(_):
    _, _, vault = open_with_token()
    for it in vault["items"]:
        L = it.get("logins", [])
        print(f"{it['kind']:8} {it['id']:22} {it['n']:32} {it['s']:9} pw {sum(1 for l in L if l.get('p'))}/{len(L)}  chats {len(it.get('chats', []))}")


def cmd_show(a):
    if not a:
        sys.exit("Usage: vault.py show <name|id> [--reveal]")
    _, _, vault = open_with_token()
    it = json.loads(json.dumps(find(vault, a[0])))
    if "--reveal" not in a:
        for l in it.get("logins", []):
            if l.get("p"):
                l["p"] = "******"
    for c in it.get("chats", []):
        c.pop("ck", None)
    print(json.dumps(it, ensure_ascii=False, indent=1))


def cmd_put(a):
    if not a:
        sys.exit("Usage: vault.py put <file.json>")
    new = json.loads(Path(a[0]).read_text(encoding="utf-8"))
    for k in ("n", "kind"):
        if not new.get(k):
            sys.exit(f"The item needs a {k!r}.")
    blob, dek, vault = open_with_token()
    items = vault["items"]
    old = next((x for x in items if new.get("id") and x["id"] == new["id"]), None) or \
          next((x for x in items if x["n"].lower() == new["n"].lower()), None)
    if old:
        # keep passwords and locked chats unless the new copy sets them
        for l in new.get("logins", []):
            if l.get("p") in (None, "", "******"):
                prev = next((p for p in old.get("logins", []) if p.get("l") == l.get("l") and p.get("u") == l.get("u")), None)
                l["p"] = prev.get("p", "") if prev else ""
        if "chats" not in new:
            new["chats"] = old.get("chats", [])
        else:
            keys = {c.get("enc"): c.get("ck") for c in old.get("chats", []) if c.get("enc")}
            for c in new["chats"]:
                if c.get("enc") and not c.get("ck") and keys.get(c["enc"]):
                    c["ck"] = keys[c["enc"]]
        new["id"] = old["id"]
        items[items.index(old)] = {**old, **new}
        verb = "Update"
    else:
        new.setdefault("id", ("acc-" if new["kind"] == "account" else "p-") + os.urandom(4).hex())
        defaults = {"d": "", "i": "ti-folder", "c": "#8b7cf6", "s": "Building", "fields": [], "logins": [], "chats": [], "note": ""}
        items.append({**defaults, **new})
        verb = "Add"
    save(blob, dek, vault, f"{verb} {new['n']}")
    print(f"{verb.rstrip('e')}ed {new['n']} ({new['id']}).")


def cmd_set_password(a):
    if len(a) < 2:
        sys.exit("Usage: vault.py set-password <name|id> <login label or user>")
    blob, dek, vault = open_with_token()
    it = find(vault, a[0])
    L = it.setdefault("logins", [])
    l = next((x for x in L if a[1].lower() in (x.get("l", "").lower(), x.get("u", "").lower())), None)
    if not l:
        l = {"l": a[1], "u": "", "p": ""}
        L.append(l)
    l["p"] = getpass.getpass(f"Password for {it['n']} / {a[1]} (hidden): ")
    save(blob, dek, vault, f"Update {it['n']}")


def cmd_add_chat(a):
    if len(a) < 3:
        sys.exit('Usage: vault.py add-chat <name|id> "<title>" <chat-key|pdf-path> [claude://link]')
    target, title, src = a[0], a[1], a[2]
    if src.lower().endswith(".pdf"):
        p = Path(src)
        p = p if p.is_absolute() else Path.home() / src
        raw, kind = p.read_bytes(), "pdf"
    else:
        raw, kind = (CHAT_SRC / f"{src}.json").read_bytes(), "chat"
    blob, dek, vault = open_with_token()
    it = find(vault, target)
    name = os.urandom(10).hex()
    ck = lock_file(raw, name)
    chat = {"t": title, "k": "chat", "enc": name, "type": kind, "ck": ck}
    if len(a) > 3:
        chat["h"] = a[3]
    it.setdefault("chats", []).append(chat)
    save(blob, dek, vault, f"Add chat to {it['n']}", [f"chats/{name}.bin"])


def cmd_upgrade(_):
    """v1 (everything locked by the master password) -> v2 (data key + master + tokens)."""
    pull()
    blob = json.loads(OUT.read_text(encoding="utf-8"))
    if blob.get("v") == 2:
        sys.exit("Already upgraded.")
    pw = getpass.getpass("Master password: ")
    print("Checking...")
    salt, iters = ub64(blob["salt"]), blob["iter"]
    old_key = master_kek(pw, salt, iters)
    try:
        vault = json.loads(unseal(old_key, blob))
    except Exception:
        sys.exit("Wrong master password. Nothing was changed.")
    vault.setdefault("settings", {})
    dek = os.urandom(32)
    # re-lock every chat file with its own key
    done = {}                                   # the same chat can be attached to several projects
    for it in vault["items"]:
        for c in it.get("chats", []):
            c.pop("src", None)
            name = c.get("enc")
            if not name or c.get("ck"):
                continue
            if name not in done:
                f = CHAT_OUT / f"{name}.bin"
                if not f.exists():
                    continue
                data = f.read_bytes()
                raw = AESGCM(old_key).decrypt(data[:12], data[12:], None)
                done[name] = lock_file(raw, name)
            c["ck"] = done[name]
    n = len(done)
    new_salt = os.urandom(16)
    out = {"v": 2, "iter": ITER, "salt": b64(new_salt),
           "wrap_pw": seal(master_kek(pw, new_salt, ITER), dek), "tokens": []}
    out.update(seal(dek, json.dumps(vault, ensure_ascii=False).encode()))
    out["updated"] = now_utc()
    OUT.write_text(json.dumps(out), encoding="utf-8")
    print(f"Upgraded: {len(vault['items'])} items, {n} chats re-locked.")
    push("Upgrade vault for access tokens", ["vault.enc.json", "chats"])


CMDS = {"login": cmd_login, "logout": cmd_logout, "list": cmd_list, "show": cmd_show, "put": cmd_put,
        "set-password": cmd_set_password, "add-chat": cmd_add_chat, "upgrade": cmd_upgrade}

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        print(__doc__)
        sys.exit(1)
    CMDS[sys.argv[1]](sys.argv[2:])
