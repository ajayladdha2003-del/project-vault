"""Lock the private vault data with the master password and publish it.

Reads   C:\\Users\\<you>\\.secrets\\project-vault-data.json   (private, never uploaded)
Writes  vault.enc.json next to this script (encrypted), then git commit + push.

Usage:
  py -3.11 lock_and_push.py                 normal update (asks for the current master password)
  py -3.11 lock_and_push.py --new-password  set or change the master password
  py -3.11 lock_and_push.py --no-push       lock only, don't push
"""
import base64, datetime, getpass, json, os, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
DATA = Path.home() / ".secrets" / "project-vault-data.json"
OUT = HERE / "vault.enc.json"
ITER = 600_000

b64 = lambda b: base64.b64encode(b).decode()


def key_for(pw: str, salt: bytes, iters: int) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters).derive(pw.encode())


def can_open(pw: str) -> bool:
    b = json.loads(OUT.read_text(encoding="utf-8"))
    try:
        AESGCM(key_for(pw, base64.b64decode(b["salt"]), b["iter"])).decrypt(
            base64.b64decode(b["iv"]), base64.b64decode(b["ct"]), None)
        return True
    except Exception:
        return False


def main():
    args = set(sys.argv[1:])
    if not DATA.exists():
        sys.exit(f"Private data file not found: {DATA}")
    try:
        data = json.loads(DATA.read_text(encoding="utf-8"))
        assert isinstance(data.get("items"), list)
    except Exception as e:
        sys.exit(f"The private data file has a mistake (check commas and quotes): {e}")

    new = "--new-password" in args or not OUT.exists()
    if new:
        print("Choose the master password. Use 4-5 random words, 16+ characters, not used anywhere else.")
        pw = getpass.getpass("Master password: ")
        if len(pw) < 16:
            sys.exit("Too short - use at least 16 characters. Nothing was changed.")
        if pw != getpass.getpass("Type it again:   "):
            sys.exit("The two didn't match. Nothing was changed.")
    else:
        pw = getpass.getpass("Master password: ")
        if not can_open(pw):
            sys.exit("Wrong master password. Nothing was changed.\n(To change it, run with --new-password.)")

    salt, iv = os.urandom(16), os.urandom(12)
    plain = json.dumps({"items": data["items"]}, ensure_ascii=False).encode()
    ct = AESGCM(key_for(pw, salt, ITER)).encrypt(iv, plain, None)
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    OUT.write_text(json.dumps({"v": 1, "iter": ITER, "salt": b64(salt), "iv": b64(iv), "ct": b64(ct), "updated": now}), encoding="utf-8")
    n_pw = sum(1 for it in data["items"] for l in it.get("logins", []) if l.get("p"))
    print(f"Locked {len(data['items'])} items ({n_pw} passwords) into vault.enc.json")

    if "--no-push" in args:
        return
    git = lambda *a: subprocess.run(["git", "-C", str(HERE), *a], check=True)
    git("add", "vault.enc.json")
    if subprocess.run(["git", "-C", str(HERE), "diff", "--cached", "--quiet"]).returncode == 0:
        print("No change to publish.")
        return
    git("commit", "-q", "-m", f"Update vault {now[:16]}")
    git("push", "-q")
    print("Published. The live page shows it within about a minute.")


if __name__ == "__main__":
    main()
