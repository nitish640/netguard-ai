"""Flow-level features shared by training, detection and live capture."""

FEATURES = [
    "duration",          # seconds the flow lasted
    "src_bytes",         # bytes sent by the source
    "dst_bytes",         # bytes sent back by the destination
    "packets",           # total packets in the flow
    "avg_pkt_size",      # mean packet size in bytes
    "syn_ratio",         # fraction of packets carrying SYN with no ACK
    "unique_dst_ports",  # distinct destination ports hit by this source in the window
    "conn_rate",         # connections per second from this source in the window
    "auth_attempts",     # authentication attempts seen in the flow (SSH/FTP/HTTP login)
    "dst_port",          # destination port of the flow
]

LABELS = ["normal", "port_scan", "dos_syn_flood", "brute_force", "exfiltration"]

SEVERITY = {
    "normal": "none",
    "port_scan": "medium",
    "dos_syn_flood": "high",
    "brute_force": "high",
    "exfiltration": "critical",
}

EXPLANATION = {
    "port_scan": "One source probed many destination ports with tiny, mostly unanswered SYN packets.",
    "dos_syn_flood": "Very high connection rate of SYN packets with no completed handshakes.",
    "brute_force": "Repeated authentication attempts against a login service from one source.",
    "exfiltration": "Unusually large outbound transfer with almost no response traffic.",
}
