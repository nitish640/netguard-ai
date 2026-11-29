"""Live packet capture -> flow features (requires scapy and root privileges).

Aggregates packets into 5-tuple flows, keeps per-source sliding-window counters,
and yields feature rows compatible with features.FEATURES.
Only run on networks you own or are authorised to monitor.
"""
import time
from collections import defaultdict, deque

import pandas as pd


def live_flows(iface=None, flow_timeout=5.0, window=10.0):
    try:
        from scapy.all import IP, TCP, sniff  # type: ignore
    except ImportError as e:
        raise SystemExit("Live mode needs scapy: pip install scapy (and run as root)") from e

    flows = {}
    src_ports = defaultdict(deque)   # src -> deque[(t, dst_port)]
    src_conns = defaultdict(deque)   # src -> deque[t]
    ready = deque()

    def flush(now):
        for key in [k for k, f in flows.items() if now - f["last"] > flow_timeout]:
            f = flows.pop(key)
            src = key[0]
            ports = {p for t, p in src_ports[src] if now - t <= window}
            conns = [t for t in src_conns[src] if now - t <= window]
            pk = max(f["packets"], 1)
            ready.append(pd.Series({
                "src_ip": src,
                "duration": max(f["last"] - f["first"], 0.001),
                "src_bytes": f["bytes"], "dst_bytes": f["resp_bytes"],
                "packets": pk, "avg_pkt_size": f["bytes"] / pk,
                "syn_ratio": f["syn"] / pk,
                "unique_dst_ports": len(ports),
                "conn_rate": len(conns) / window,
                "auth_attempts": f["auth"], "dst_port": key[3],
            }))

    def on_packet(pkt):
        if IP not in pkt or TCP not in pkt:
            return
        now = time.time()
        ip, tcp = pkt[IP], pkt[TCP]
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        rev = (ip.dst, tcp.dport, ip.src, tcp.sport)
        if rev in flows:
            flows[rev]["resp_bytes"] += len(pkt)
            flows[rev]["last"] = now
            return
        f = flows.setdefault(key, dict(first=now, last=now, bytes=0, resp_bytes=0,
                                       packets=0, syn=0, auth=0))
        if f["packets"] == 0:
            src_ports[ip.src].append((now, tcp.dport))
            src_conns[ip.src].append(now)
        f["bytes"] += len(pkt)
        f["packets"] += 1
        f["last"] = now
        flags = int(tcp.flags)
        if flags & 0x02 and not flags & 0x10:
            f["syn"] += 1
        if tcp.dport in (21, 22, 3389) and len(bytes(tcp.payload)) > 0:
            f["auth"] += 1

    while True:
        sniff(iface=iface, prn=on_packet, store=False, timeout=1, filter="tcp")
        flush(time.time())
        while ready:
            yield ready.popleft()
