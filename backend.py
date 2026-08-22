import base64, os, re, shutil, subprocess, time
from pathlib import Path
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI(title="HomeVPN Manager")
CONFIG = Path(os.getenv("WIREGUARD_CONFIG_DIR", "/wireguard"))
CONTAINER = os.getenv("WIREGUARD_CONTAINER", "wireguard")
COMPOSE = Path(os.getenv("COMPOSE_DIR", "/compose"))

# A WireGuard peer is considered online when its latest handshake is recent.
# 3 minutes gives some tolerance for mobile networks while still detecting
# disconnected devices reasonably quickly.
ONLINE_SECONDS = int(os.getenv("WIREGUARD_ONLINE_SECONDS", "180"))


class Req(BaseModel):
    name: str


def safe(n):
    n = re.sub(r"[^A-Za-z0-9_-]+", "-", n.strip()).strip("-_").lower()
    if not n or len(n) > 40:
        raise HTTPException(400, "Use 1-40 letters, numbers, - or _.")
    return n


def info(n):
    d = CONFIG / f"peer_{n}"
    c = d / f"peer_{n}.conf"
    q = d / f"peer_{n}.png"
    if not c.exists() or not q.exists():
        raise HTTPException(404, "Peer files not found.")

    txt = c.read_text()
    m = re.search(r"^Address\s*=\s*([0-9.]+)", txt, re.M)
    return {
        "name": n,
        "ip": m.group(1) if m else "Unknown",
        "config": txt,
        "qr_base64": base64.b64encode(q.read_bytes()).decode(),
    }


def wg_dump():
    """Return `wg show wg0 dump` as text.

    Dump format is designed for scripts and avoids trying to correlate the
    server public key from a client config with the client's peer key.
    """
    try:
        return subprocess.check_output(
            ["docker", "exec", CONTAINER, "wg", "show", "wg0", "dump"],
            text=True,
            timeout=5,
        )
    except Exception:
        return ""


def peer_runtime_by_ip():
    """Map a WireGuard peer's AllowedIPs/VPN IP to runtime statistics."""
    out = wg_dump()
    if not out:
        return {}

    lines = [line for line in out.splitlines() if line.strip()]
    if len(lines) < 2:
        return {}

    now = int(time.time())
    result = {}

    # First line is the interface. Every following line is a peer:
    # public_key, preshared_key, endpoint, allowed_ips, latest_handshake,
    # rx_bytes, tx_bytes, persistent_keepalive, ...
    for line in lines[1:]:
        fields = line.split("\t")
        if len(fields) < 8:
            continue

        public_key = fields[0]
        endpoint = fields[2] or None
        allowed_ips = fields[3]

        try:
            handshake = int(fields[4])
            rx_bytes = int(fields[5])
            tx_bytes = int(fields[6])
        except (ValueError, IndexError):
            continue

        for allowed in allowed_ips.split(","):
            allowed = allowed.strip()
            if not allowed:
                continue
            ip = allowed.split("/", 1)[0]
            age = None if handshake == 0 else max(0, now - handshake)
            online = handshake > 0 and age <= ONLINE_SECONDS

            result[ip] = {
                "online": online,
                "last_handshake": handshake or None,
                "last_seen_seconds": age,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "endpoint": endpoint,
                "public_key": public_key,
            }

    return result


def format_last_seen(epoch):
    if not epoch:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()



def peer_public_key_by_ip(ip):
    """Find the server-side peer public key for a VPN IP."""
    out = wg_dump()
    if not out:
        return None
    lines = [line for line in out.splitlines() if line.strip()]
    for line in lines[1:]:
        fields = line.split("\t")
        if len(fields) < 8:
            continue
        public_key = fields[0]
        for allowed in fields[3].split(","):
            if allowed.strip().split("/", 1)[0] == ip:
                return public_key
    return None


def remove_peer_from_wg_conf(ip):
    """Remove the [Peer] block whose AllowedIPs contains the given VPN IP."""
    wg_conf = CONFIG / "wg_confs" / "wg0.conf"
    if not wg_conf.exists():
        raise HTTPException(500, "WireGuard configuration file not found.")

    lines = wg_conf.read_text().splitlines(keepends=True)
    blocks = []
    current = []
    in_peer = False

    for line in lines:
        if line.strip() == "[Peer]":
            if current:
                blocks.append((in_peer, current))
            current = [line]
            in_peer = True
        else:
            current.append(line)
    if current:
        blocks.append((in_peer, current))

    removed = False
    output = []
    for is_peer, block in blocks:
        block_text = "".join(block)
        if is_peer and re.search(
            rf"^AllowedIPs\s*=\s*{re.escape(ip)}(?:/\d+)?(?:\s*,|\s*$)",
            block_text,
            re.M,
        ):
            removed = True
            continue
        output.extend(block)

    if not removed:
        raise HTTPException(404, "Peer was not found in wg0.conf.")

    wg_conf.write_text("".join(output))


def remove_peer_from_env(name):
    """Remove a peer name from WIREGUARD_PEERS in the compose .env."""
    env = COMPOSE / ".env"
    if not env.exists():
        raise HTTPException(500, "Compose .env not found.")

    lines = env.read_text().splitlines()
    found = False
    new = []
    for line in lines:
        if line.startswith("WIREGUARD_PEERS="):
            found = True
            ps = [x.strip() for x in line.split("=", 1)[1].split(",") if x.strip()]
            ps = [x for x in ps if x != name]
            new.append("WIREGUARD_PEERS=" + ",".join(ps))
        else:
            new.append(line)

    if not found:
        raise HTTPException(500, "WIREGUARD_PEERS not found.")

    env.write_text("\n".join(new) + "\n")


def peers():
    runtime = peer_runtime_by_ip()
    ans = []

    for d in sorted(CONFIG.glob("peer_*")):
        if not d.is_dir():
            continue
        n = d.name[5:]
        try:
            i = info(n)
        except Exception:
            continue

        stats = runtime.get(i["ip"], {})
        ans.append(
            {
                "name": n,
                "ip": i["ip"],
                "online": bool(stats.get("online", False)),
                "last_seen_seconds": stats.get("last_seen_seconds"),
                "last_handshake": format_last_seen(stats.get("last_handshake")),
                "rx_bytes": stats.get("rx_bytes", 0),
                "tx_bytes": stats.get("tx_bytes", 0),
                "endpoint": stats.get("endpoint"),
            }
        )

    return ans


@app.get("/")
def home():
    return FileResponse("/app/static/index.html")


@app.get("/api/peers")
def list_peers():
    return peers()


@app.get("/api/peers/{name}")
def get_peer(name: str):
    return info(safe(name))


@app.post("/api/peers")
def create(r: Req):
    n = safe(r.name)
    d = CONFIG / f"peer_{n}"
    if d.exists():
        raise HTTPException(409, "A peer with that name already exists.")

    env = COMPOSE / ".env"
    if not env.exists():
        raise HTTPException(500, "Compose .env not found.")

    lines = env.read_text().splitlines()
    found = False
    new = []
    for line in lines:
        if line.startswith("WIREGUARD_PEERS="):
            found = True
            ps = [x.strip() for x in line.split("=", 1)[1].split(",") if x.strip()]
            if n not in ps:
                ps.append(n)
            new.append("WIREGUARD_PEERS=" + ",".join(ps))
        else:
            new.append(line)

    if not found:
        raise HTTPException(500, "WIREGUARD_PEERS not found.")

    env.write_text("\n".join(new) + "\n")

    try:
        subprocess.run(
            ["docker", "compose", "up", "-d", "wireguard"],
            cwd=COMPOSE,
            check=True,
            timeout=120,
        )
    except Exception as e:
        raise HTTPException(500, f"WireGuard restart failed: {e}")

    for _ in range(30):
        if (d / f"peer_{n}.conf").exists() and (d / f"peer_{n}.png").exists():
            return info(n)
        time.sleep(1)

    raise HTTPException(500, "Peer files were not generated yet.")


@app.delete("/api/peers/{name}")
def revoke_peer(name: str):
    n = safe(name)
    d = CONFIG / f"peer_{n}"
    if not d.exists():
        raise HTTPException(404, "Peer not found.")

    # Read the assigned VPN address before removing the peer files.
    i = info(n)
    ip = i["ip"]
    public_key = peer_public_key_by_ip(ip)
    if not public_key:
        raise HTTPException(404, "Active WireGuard peer not found.")

    # 1. Remove the peer from the live WireGuard interface immediately.
    try:
        subprocess.run(
            ["docker", "exec", CONTAINER, "wg", "set", "wg0", "peer", public_key, "remove"],
            check=True,
            timeout=10,
        )
    except Exception as e:
        raise HTTPException(500, f"Could not revoke active WireGuard peer: {e}")

    # 2. Remove it from the persistent server config.
    remove_peer_from_wg_conf(ip)

    # 3. Remove it from WIREGUARD_PEERS so a future container recreation does not bring it back.
    remove_peer_from_env(n)

    # 4. Delete the client config/QR containing the private key.
    shutil.rmtree(d)

    return {"status": "revoked", "name": n, "ip": ip}


@app.get("/health")
def health():
    return {"status": "ok", "wireguard": bool(wg_dump())}
