import os
import sys


def main():
    src, dst = sys.argv[1], sys.argv[2]
    text = open(src, "r", encoding="utf-8").read()
    section = ""
    vals = {"Interface": {}, "Peer": {}}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            section = line.strip("[]")
            continue
        if "=" in line and section in vals:
            key, value = line.split("=", 1)
            vals[section].setdefault(key.strip(), []).append(value.strip())

    iface = vals["Interface"]
    peer = vals["Peer"]
    if not iface.get("PrivateKey") or not peer.get("PublicKey") or not peer.get("Endpoint"):
        raise SystemExit("incomplete wgcf profile")

    out = ["[Interface]"]
    out.append("PrivateKey = " + iface["PrivateKey"][0])
    for address in iface.get("Address", []):
        out.append("Address = " + address)
    out.append("DNS = 1.1.1.1")
    out.append("MTU = " + (iface.get("MTU") or ["1280"])[0])
    out.append("[Peer]")
    out.append("PublicKey = " + peer["PublicKey"][0])
    out.append("Endpoint = " + peer["Endpoint"][0])
    allowed = peer.get("AllowedIPs") or ["0.0.0.0/0", "::/0"]
    out.append("AllowedIPs = " + ", ".join(allowed))
    out.append("PersistentKeepalive = 25")
    out.append("[Socks5]")
    out.append("BindAddress = 127.0.0.1:25344")
    out.append("[http]")
    out.append("BindAddress = 127.0.0.1:25345")

    with open(dst, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    os.chmod(dst, 0o600)


if __name__ == "__main__":
    main()
