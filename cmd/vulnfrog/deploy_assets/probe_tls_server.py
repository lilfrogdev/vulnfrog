if isinstance(doc, dict):
    server_cfg = None
    if "server" in doc and doc["server"] is not None:
        if isinstance(doc["server"], dict):
            server_cfg = doc["server"]
    else:
        server_cfg = doc
    if isinstance(server_cfg, dict):
        tls = server_cfg.get("tls")
        if isinstance(tls, dict):
            emit("VF_SERVER_TLS_MIN", normalize(tls.get("min_version")))
            emit("VF_SERVER_TLS_OUTBOUND_MIN", normalize(tls.get("outbound_min_version")))
