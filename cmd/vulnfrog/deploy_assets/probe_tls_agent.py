if isinstance(doc, dict):
    if "agent" in doc and doc["agent"] is not None:
        if isinstance(doc["agent"], dict):
            emit("VF_AGENT_TLS_MIN", normalize(doc["agent"].get("tls_min_version")))
    else:
        emit("VF_AGENT_TLS_MIN", normalize(doc.get("tls_min_version")))
