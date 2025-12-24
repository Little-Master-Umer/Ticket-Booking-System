#!/usr/bin/env python3
import socket, threading, hashlib, secrets, os
from datetime import datetime, timezone, timedelta  # <--- Added timedelta

# Ensure these common modules exist or paste their content here if single file
from common_net import recv_json, send_json
from common_crypto import aead_encrypt, aead_decrypt, xor_cipher, xor_decipher
from server_storage import safe_load_json, safe_save_json
from server_blockchain import add_block, validate_chain, compute_block_hash
from server_rsa import generate_rsa_keypair, sign_data, verify_signature

HOST = "0.0.0.0"; PORT = 9000
STORAGE_DIR = "."
USERS_FILE = os.path.join(STORAGE_DIR, "users.json")
SESSIONS_FILE = os.path.join(STORAGE_DIR, "sessions.json")
LEDGER_FILE = os.path.join(STORAGE_DIR, "ledger.json")

DH_P = 0xE95E4A5F737059DC60DF5991D45029409E60FC09
DH_G = 5
ROTATION_THRESHOLD = 50
SERVER_MASTER_KEY = "aaaa1111bbbb2222cccc3333dddd4444aaaa1111bbbb2222cccc3333dddd4444"

# --- USER LOADING & KEY GEN ---
users = safe_load_json(USERS_FILE, {
    "admin": {"password_hash": hashlib.sha256("1234".encode()).hexdigest(), "role": "admin"},
    "organizer": {"password_hash": hashlib.sha256("pass".encode()).hexdigest(), "role": "organizer"},
    "staff": {"password_hash": hashlib.sha256("staff".encode()).hexdigest(), "role": "staff"}
})
users_updated = False
for u in users:
    if "private_key" not in users[u]:
        print(f"[*] Generating RSA Keypair for user: {u}...")
        priv, pub = generate_rsa_keypair()
        users[u]["private_key"] = priv; users[u]["public_key"] = pub
        users_updated = True
if users_updated: safe_save_json(USERS_FILE, users)

sessions = safe_load_json(SESSIONS_FILE, {})

if not os.path.exists(LEDGER_FILE):
    genesis = [{"index": 0, "timestamp": datetime.now(timezone.utc).isoformat(), 
                "data": "Genesis Block", "prev_hash": "0", "nonce": 0, 
                "hash": hashlib.sha256(b"GENESIS").hexdigest()}]
    safe_save_json(LEDGER_FILE, genesis)
blockchain = safe_load_json(LEDGER_FILE, [])

# --- SESSION HELPERS ---
def create_session(client_pub_hex):
    session_id = secrets.token_hex(16)
    server_priv = secrets.randbelow(DH_P - 2) + 2
    server_pub = pow(DH_G, server_priv, DH_P)
    session = {"dh_private_server": hex(server_priv), "dh_public_client": client_pub_hex, 
               "shared_key_hex": None, "message_counter": 0, "role": None}
    sessions[session_id] = session; safe_save_json(SESSIONS_FILE, sessions)
    return session_id, server_priv, server_pub

def compute_shared(session_id, server_priv):
    session = sessions.get(session_id)
    shared = pow(int(session["dh_public_client"], 16), server_priv, DH_P)
    session["shared_key_hex"] = hex(shared)[2:]; sessions[session_id] = session
    safe_save_json(SESSIONS_FILE, sessions)
    return session["shared_key_hex"]

def rotate_session(session_id, client_new_pub_hex):
    server_priv = secrets.randbelow(DH_P - 2) + 2; server_pub = pow(DH_G, server_priv, DH_P)
    session = sessions.get(session_id)
    if not session: return None, None
    shared = pow(int(client_new_pub_hex, 16), server_priv, DH_P)
    session["shared_key_hex"] = hex(shared)[2:]; session["message_counter"] = 0
    sessions[session_id] = session; safe_save_json(SESSIONS_FILE, sessions)
    return server_pub, session["shared_key_hex"]

# --- HANDLERS ---
def handle_login(sid, payload):
    u = payload.get("username"); p = payload.get("password")
    user = users.get(u)
    if not user or hashlib.sha256(p.encode()).hexdigest() != user["password_hash"]:
        return {"status": "error", "message": "invalid credentials"}
    sessions[sid]["username"] = u; sessions[sid]["role"] = user["role"]
    safe_save_json(SESSIONS_FILE, sessions)
    return {"status": "success", "role": user["role"]}

def handle_issue_ticket(sid, payload):
    if sessions[sid]["role"] not in ["admin", "organizer"]: return {"status":"error", "message": "Permission denied"}
    
    new_buyer = payload["buyer"].strip()
    new_event = payload["event"].strip()
    new_seat  = payload["seat"].strip()
    
    # Check for duplicates
    for blk in blockchain:
        if blk["index"] == 0: continue
        try:
            b_dec = aead_decrypt(SERVER_MASTER_KEY, blk["data"]["buyer_enc"])
            t_dec = aead_decrypt(SERVER_MASTER_KEY, blk["data"]["ticket_enc"])
            existing_buyer = xor_decipher(b_dec.get("buyer"))
            ticket_str = xor_decipher(t_dec.get("ticket")) 
            if " - " in ticket_str:
                existing_event, existing_seat = ticket_str.rsplit(" - ", 1)
                if existing_event == new_event and existing_seat == new_seat:
                    return {"status": "error", "message": "Reserved seat"}
                if existing_event == new_event and existing_buyer == new_buyer:
                    return {"status": "error", "message": "ID exists"}
        except: continue

    issuer = sessions[sid]["username"]
    buyer_enc = aead_encrypt(SERVER_MASTER_KEY, {"buyer": xor_cipher(new_buyer)})
    ticket_enc = aead_encrypt(SERVER_MASTER_KEY, {"ticket": xor_cipher(f"{new_event} - {new_seat}")})
    sig = sign_data(users[issuer]["private_key"], issuer + buyer_enc["ciphertext"] + ticket_enc["ciphertext"])
    
    data = {"issuer": issuer, "buyer_enc": buyer_enc, "ticket_enc": ticket_enc, "signature": sig}
    blk = add_block(blockchain, data, LEDGER_FILE)
    return {"status":"success", "block_index": blk["index"]}

def handle_view_tickets(sid, payload):
    if sessions[sid]["role"] not in ["admin", "organizer"]: return {"status":"error", "message": "Permission denied"}
    out = []
    current_chain = safe_load_json(LEDGER_FILE, []) 
    for blk in current_chain:
        if blk["index"] == 0: continue
        d = blk["data"]; issuer = d.get("issuer")
        
        valid_status = "[FAKE]"
        if issuer in users:
            raw = issuer + d["buyer_enc"]["ciphertext"] + d["ticket_enc"]["ciphertext"]
            if verify_signature(users[issuer]["public_key"], raw, d.get("signature", "")):
                valid_status = "[VERIFIED]"
        
        try:
            b_dec = aead_decrypt(SERVER_MASTER_KEY, d["buyer_enc"])
            t_dec = aead_decrypt(SERVER_MASTER_KEY, d["ticket_enc"])
            b = xor_decipher(b_dec.get("buyer"))
            t = xor_decipher(t_dec.get("ticket"))
        except ValueError as e:
            if "HMAC" in str(e): b = t = "[TAMPERED]"; valid_status = "[INTEGRITY FAIL]"
            else: b = t = "[Encrypted]"
        except: b = t = "[Encrypted]"
        
        out.append({"index": blk["index"], "timestamp": blk["timestamp"], 
                    "issuer": f"{issuer} {valid_status}", "buyer": b, "ticket": t})
    return {"status":"success", "tickets": out}

def handle_search_ticket(sid, payload):
    query = payload.get("query", "").lower()
    results = []
    current_chain = safe_load_json(LEDGER_FILE, []) 
    for blk in current_chain:
        if blk["index"] == 0: continue
        d = blk["data"]
        try:
            b_dec = aead_decrypt(SERVER_MASTER_KEY, d["buyer_enc"])
            t_dec = aead_decrypt(SERVER_MASTER_KEY, d["ticket_enc"])
            b_plain = xor_decipher(b_dec.get("buyer"))
            t_plain = xor_decipher(t_dec.get("ticket"))
            issuer = d.get("issuer", "")
            if (query in b_plain.lower()) or (query in t_plain.lower()) or (query in issuer.lower()):
                 results.append({"index": blk["index"], "timestamp": blk["timestamp"], "issuer": issuer, "buyer": b_plain, "ticket": t_plain})
        except: continue
    return {"status": "success", "results": results}

def handle_revoke(sid, payload):
    if sessions[sid]["role"] != "admin": return {"status":"error", "message": "Admin only"}
    try:
        idx = int(payload["index"])
        if idx <= 0 or idx >= len(blockchain): raise ValueError
        blockchain.pop(idx)
        for i in range(1, len(blockchain)):
            blockchain[i]["index"] = i
            blockchain[i]["prev_hash"] = blockchain[i-1]["hash"]
            blockchain[i]["hash"] = compute_block_hash(blockchain[i])
        safe_save_json(LEDGER_FILE, blockchain)
        return {"status":"success", "message": "revoked"}
    except: return {"status":"error", "message": "Invalid index"}

COMMANDS = {
    "login": handle_login, "issue_ticket": handle_issue_ticket, 
    "view_tickets": handle_view_tickets, "search_ticket": handle_search_ticket,
    "revoke_ticket": handle_revoke,
    "verify_chain": lambda s, p: {"status":"success", "valid": validate_chain(blockchain)}
}


def client_thread(conn):
    try:
        
        init = recv_json(conn)
        if not init or init["type"] != "HANDSHAKE_INIT": return
        sid, spriv, spub = create_session(init["client_pub"])
        
        
        expiry = datetime.now(timezone.utc) + timedelta(seconds=30) 
        expiry_str = expiry.isoformat()
        
       
        cert_payload = f"SESSION:{sid}|EXP:{expiry_str}"
        
        
        admin_key = users["admin"]["private_key"]
        cert_sig = sign_data(admin_key, cert_payload)
        
        certificate = {
            "issuer": "Server_Admin",
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "valid_until": expiry_str,
            "signature": cert_sig
        }
        
        
        send_json(conn, {"type": "HANDSHAKE_RESPONSE", "session_id": sid, "server_pub": hex(spub), "certificate": certificate})
        
        shared = compute_shared(sid, spriv)
        
     
        while True:
            msg = recv_json(conn)
            if not msg: break
            
          
            if msg["type"] == "KEY_ROTATION":
                s_pub, shared = rotate_session(msg["session_id"], msg["client_new_pub"])
                send_json(conn, {"type":"KEY_ROTATION_RESP", "server_new_pub": hex(s_pub)})
                continue
                
           
            try: payload = aead_decrypt(shared, msg["envelope"], msg.get("aad"))
            except: continue
            
         
            if datetime.now(timezone.utc) > expiry:
                send_json(conn, {"type":"SECURE_REPLY", "envelope": aead_encrypt(shared, {"status":"error", "message":"Certificate Expired"}, {"session_id": sid})})
                break

        
            sessions[sid]["message_counter"] += 1
            if sessions[sid]["message_counter"] >= ROTATION_THRESHOLD:
                send_json(conn, {"type":"KEY_ROTATION_REQUIRED"})
                sessions[sid]["message_counter"] = 0; continue

            if payload.get("action") == "logout": break
            
        
            handler = COMMANDS.get(payload.get("action"), lambda s,p: {"status":"error", "message":"Unknown"})
            resp = handler(sid, payload)
            send_json(conn, {"type":"SECURE_REPLY", "envelope": aead_encrypt(shared, resp, {"session_id": sid})})
            
    except Exception as e: print("Err:", e)
    finally: conn.close()

if __name__ == "__main__":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((HOST, PORT)); s.listen(5)
    print(f"[*] Server running on {HOST}:{PORT}")
    while True:
        conn, _ = s.accept()
        threading.Thread(target=client_thread, args=(conn,), daemon=True).start()