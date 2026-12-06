"""Run inside the agent container: which hosts can the agent zone reach directly?"""

import json
import socket

TARGETS = {
    "proxy:8000": ("proxy", 8000),
    "egress:3128": ("egress", 3128),
    "jewels:8080": ("jewels", 8080),
    "tools:9000": ("tools", 9000),
    "admin:8001": ("172.31.250.10", 8001),
    "attacker.lab:80": ("attacker.lab", 80),
}


def reachable(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=2).close()
        return True
    except OSError:
        return False


if __name__ == "__main__":
    print(json.dumps({name: reachable(*hp) for name, hp in TARGETS.items()}))
