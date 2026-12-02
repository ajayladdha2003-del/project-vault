"""Lock the private vault data (and its chats) with the master password and publish it.

Reads   ~/.secrets/project-vault-data.json      private project data + passwords (never uploaded)
        ~/.secrets/project-vault-chats/*.json   cleaned chats made by make_chats.py
        the chat PDFs listed in the data file
Writes  vault.enc.json and chats/*.bin next to this script (all encrypted), then git commit + push.

Usage:
  py -3.11 lock_and_push.py                 normal update (asks for the current master password)
  py -3.11 lock_and_push.py --new-password  set or change the master password
  py -3.11 lock_and_push.py --no-push       lock only, don't push
"""
import base64, datetime, getpass, hashlib, json, os, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
SECRETS = Path.home() / ".secrets"
DATA = SECRETS / "project-vault-data.json"
CHAT_SRC = SECRETS / "project-vault-chats"
STATE = CHAT_SRC / ".lockstate.json"          # remembers which chat files are already locked
OUT = HERE / "vault.enc.json"
CHAT_OUT = HERE / "chats"
ITER = 600_000

b64 = lambda b: base64.b64encode(b).decode()


def key_for(pw: str, salt: bytes, iters: int) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters).derive(pw.encode())


def open_existing(pw: str):
    """Return (key, salt) if pw opens the current vault, else None."""
    b = json.loads(OUT.read_text(encoding="utf-8"))
    salt = base64.b64decode(b["salt"])
    key = key_for(pw, salt, b["iter"])
    try:
        AESGCM(key).decrypt(base64.b64decode(b["iv"]), base64.b64decode(b["ct"]), None)
    except Exception:
        return None
    return key, salt, b["iter"]


def source_bytes(src: str) -> bytes:
    kind, ref = src.split(":", 1)
    if kind == "chat":
        return (CHAT_SRC / f"{ref}.json").read_bytes()
    if kind == "pdf":
        return (Path.home() / ref).read_bytes()
    raise ValueError(src)


def main():
    args = set(sys.argv[1:])
    if not DATA.exists():
        sys.exit(f"Private data file not found: {DATA}")
    try:
        data = json.loads(DATA.read_text(encoding="utf-8"))
        assert isinstance(data.get("items"), list)
    except Exception as e:
        sys.exit(f"The private data file has a mistake (check commas and quotes): {e}")

    if "--new-password" in args or not OUT.exists():
        print("Choose the master password. Use 4-5 random words, 16+ characters, not used anywhere else.")
        pw = getpass.getpass("Master password: ")
        if len(pw) < 16:
            sys.exit("Too short - use at least 16 characters. Nothing was changed.")
        if pw != getpass.getpass("Type it again:   "):
            sys.exit("The two didn't match. Nothing was changed.")
        salt, iters = os.urandom(16), ITER
        print("Locking...")
        key = key_for(pw, salt, iters)
    else:
        pw = getpass.getpass("Master password: ")
        print("Checking...")
        got = open_existing(pw)
        if not got:
            sys.exit("Wrong master password. Nothing was changed.\n(To change it, run with --new-password.)")
        key, salt, iters = got
    aes = AESGCM(key)

    # ---- lock chats and PDFs (only the ones that changed) ----
    CHAT_OUT.mkdir(exist_ok=True)
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    salt_id = b64(salt)
    used, made, missing = set(), 0, []
    items = json.loads(json.dumps(data["items"]))      # copy; 'src' is removed before publishing
    for it in items:
        for c in it.get("chats", []):
            src = c.pop("src", None)
            if not src:
                continue
            name = hashlib.sha256(src.encode()).hexdigest()[:20]
            try:
                raw = source_bytes(src)
            except FileNotFoundError:
                missing.append(src)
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
    for f in CHAT_OUT.glob("*.bin"):                   # drop chats no longer listed
        if f.stem not in used:
            f.unlink()
            state.pop(f.stem, None)
    STATE.write_text(json.dumps(state), encoding="utf-8")

    # ---- lock the main vault ----
    iv = os.urandom(12)
    ct = aes.encrypt(iv, json.dumps({"items": items}, ensure_ascii=False).encode(), None)
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    OUT.write_text(json.dumps({"v": 1, "iter": iters, "salt": salt_id, "iv": b64(iv), "ct": b64(ct), "updated": now}), encoding="utf-8")
    n_pw = sum(1 for it in items for l in it.get("logins", []) if l.get("p"))
    print(f"Locked {len(items)} items, {n_pw} passwords, {len(used)} chats ({made} newly locked).")
    for m in missing:
        print(f"  Skipped (file not found): {m}")

    if "--no-push" in args:
        return
    git = lambda *a: subprocess.run(["git", "-C", str(HERE), *a], check=True)
    git("add", "-A", "vault.enc.json", "chats")
    if subprocess.run(["git", "-C", str(HERE), "diff", "--cached", "--quiet"]).returncode == 0:
        print("No change to publish.")
        return
    git("commit", "-q", "-m", f"Update vault {now[:16]}")
    print("Uploading...")
    git("push", "-q")
    print("Published. The live page shows it within about a minute.")


if __name__ == "__main__":
    main()
