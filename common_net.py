import json

def recv_json(conn):
    """Receives length-prefixed JSON data from a socket."""
    try:
        raw_len = conn.recv(8)
        if not raw_len: return None
        ln = int.from_bytes(raw_len, "big")
        data = b""
        while len(data) < ln:
            chunk = conn.recv(ln - len(data))
            if not chunk: break
            data += chunk
        return json.loads(data.decode())
    except:
        return None

def send_json(conn, obj):
    """Sends length-prefixed JSON data over a socket."""
    b = json.dumps(obj, separators=(",", ":")).encode()
    ln = len(b).to_bytes(8, "big")
    conn.sendall(ln + b)