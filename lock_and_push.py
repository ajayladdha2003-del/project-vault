"""Add build chats (and PDFs) to the vault from this PC, then publish.

The live vault (vault.enc.json) is the master copy - projects, logins and passwords are
edited in the vault page itself. This script only:
  1. pulls the latest vault from GitHub (so web edits are kept),
  2. adds chats queued in  ~/.secrets/project-vault-pending.json,
  3. locks any new or changed chat/PDF files into chats/*.bin,
  4. commits and pushes.

Usage:
  py -3.11 lock_and_push.py                 normal run (asks for the master password)
  py -3.11 lock_and_push.py --new-password  change the master password (re-locks everything)
  py -3.11 lock_and_push.py --no-push       don't pull or push (testing)

Pending file format:
  {"add_chats": [{"project": "<project id or name>", "t": "Title", "src": "chat:<key>" or "pdf:<path under home>",
                  "h": "claude://... (optional)"}]}
"""
import base64, datetime, getpass, hashlib, json, os, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
SECRETS = Path.home() / ".secrets"
LEGACY = SECRETS / "project-vault-data.json"       # only used to create the very first vault / recover chat sources
PENDING = SECRETS / "project-vault-pending.json"
CHAT_SRC = SECRETS / "project-vault-chats"
STATE = CHAT_SRC / ".lockstate.json"
OUT = HERE / "vault.enc.json"
CHAT_OUT = HERE / "chats"
ITER = 600_000

b64 = lambda b: base64.b64encode(b).decode()
enc_name = lambda src: hashlib.sha256(src.encode()).hexdigest()[:20]


def key_for(pw, salt, iters):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters).derive(pw.encode())


def git(*a, check=True):
    return subprocess.run(["git", "-C", str(HERE), *a], check=check)


def source_bytes(src):
    kind, ref = src.split(":", 1)
    return (CHAT_SRC / f"{ref}.json").read_bytes() if kind == "chat" else (Path.home() / ref).read_bytes()


def ask_new_password():
    print("Choose the master password. Use 4-5 random words, 16+ characters, not used anywhere else.")
    pw = getpass.getpass("Master password: ")
    if len(pw) < 16:
        sys.exit("Too short - use at least 16 characters. Nothing was changed.")
    if pw != getpass.getpass("Type it again:   "):
        sys.exit("The two didn't match. Nothing was changed.")
    return pw


def main():
    args = set(sys.argv[1:])
    push = "--no-push" not in args
    if push and OUT.exists():
        print("Getting the latest vault from GitHub...")
        git("pull", "-q", "--rebase")

    # ---- open the vault ----
    if not OUT.exists():
        if not LEGACY.exists():
            sys.exit("No vault yet and no starting data file.")
        vault = {"items": json.loads(LEGACY.read_text(encoding="utf-8"))["items"], "settings": {}}
        pw = ask_new_password()
        salt, iters = os.urandom(16), ITER
    else:
        blob = json.loads(OUT.read_text(encoding="utf-8"))
        pw = getpass.getpass("Current master password: ")
        print("Checking...")
        salt, iters = base64.b64decode(blob["salt"]), blob["iter"]
        try:
            vault = json.loads(AESGCM(key_for(pw, salt, iters)).decrypt(
                base64.b64decode(blob["iv"]), base64.b64decode(blob["ct"]), None))
        except Exception:
            sys.exit("Wrong master password. Nothing was changed.")
        if "--new-password" in args:
            pw = ask_new_password()
            salt, iters = os.urandom(16), ITER
    vault.setdefault("settings", {})
    items = vault["items"]
    aes = AESGCM(key_for(pw, salt, iters))
    salt_id = b64(salt)

    # ---- recover chat sources for chats locked by the first version ----
    if LEGACY.exists():
        by_hash = {}
        for it in json.loads(LEGACY.read_text(encoding="utf-8"))["items"]:
            for c in it.get("chats", []):
                if c.get("src"):
                    by_hash[enc_name(c["src"])] = c["src"]
        for it in items:
            for c in it.get("chats", []):
                if c.get("enc") and not c.get("src") and c["enc"] in by_hash:
                    c["src"] = by_hash[c["enc"]]

    # ---- add queued chats ----
    added = 0
    if PENDING.exists():
        for p in json.loads(PENDING.read_text(encoding="utf-8")).get("add_chats", []):
            it = next((x for x in items if x["id"] == p["project"] or x["n"].lower() == str(p["project"]).lower()), None)
            if not it:
                print(f"  Skipped - no project called {p['project']!r}")
                continue
            if any(c.get("src") == p["src"] for c in it.setdefault("chats", [])):
                continue
            it["chats"].append({k: v for k, v in {"t": p["t"], "k": "chat", "src": p["src"], "h": p.get("h")}.items() if v})
            added += 1

    # ---- lock chat / PDF files (only new or changed ones) ----
    CHAT_OUT.mkdir(exist_ok=True)
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    used, made, missing = set(), 0, []
    for it in items:
        for c in it.get("chats", []):
            src = c.get("src")
            if not src:
                if c.get("enc"):
                    used.add(c["enc"])          # locked earlier, source unknown - keep the file as it is
                continue
            name = enc_name(src)
            try:
                raw = source_bytes(src)
            except FileNotFoundError:
                missing.append(src)
                if c.get("enc"):
                    used.add(c["enc"])
                continue
            digest = hashlib.sha256(raw).hexdigest()
            c["enc"], c["type"] = name, src.split(":", 1)[0]
            used.add(name)
            st = state.get(name)
            if st and st["sha"] == digest and st["salt"] == salt_id and (CHAT_OUT / f"{name}.bin").exists():
                continue
            iv = os.urandom(12)
            (CHAT_OUT / f"{name}.bin").write_bytes(iv + aes.encrypt(iv, raw, None))
            state[name] = {"sha": digest, "salt": salt_id}
            made += 1
    for f in CHAT_OUT.glob("*.bin"):
        if f.stem not in used:
            f.unlink()
            state.pop(f.stem, None)
    STATE.write_text(json.dumps(state), encoding="utf-8")

    # ---- write the vault ----
    iv = os.urandom(12)
    ct = aes.encrypt(iv, json.dumps(vault, ensure_ascii=False).encode(), None)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    OUT.write_text(json.dumps({"v": 1, "iter": iters, "salt": salt_id, "iv": b64(iv), "ct": b64(ct), "updated": now}), encoding="utf-8")
    print(f"Vault: {len(items)} items, {len(used)} locked chats ({added} new, {made} files re-locked).")
    for m in missing:
        print(f"  Not found on this PC (kept as before): {m}")

    if PENDING.exists() and added:
        PENDING.rename(PENDING.with_name(f"project-vault-pending.done-{now[:10]}-{os.getpid()}.json"))
    if not push:
        return
    git("add", "-A", "vault.enc.json", "chats")
    if subprocess.run(["git", "-C", str(HERE), "diff", "--cached", "--quiet"]).returncode == 0:
        print("No change to publish.")
        return
    git("commit", "-q", "-m", f"Add chats {now[:16]}")
    print("Uploading...")
    git("push", "-q")
    print("Published. Open the vault link to see it.")


if __name__ == "__main__":
    main()
