#!/usr/bin/env python3
import socket, secrets, os, time, json, sys
from datetime import datetime, timezone
from common_net import recv_json, send_json
from common_crypto import aead_encrypt, aead_decrypt

# --- NEW CRYPTO IMPORTS FOR CERTIFICATE VERIFICATION ---
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

# --- CONFIGURATION ---
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9000
DH_P = 0xE95E4A5F737059DC60DF5991D45029409E60FC09
DH_G = 5

# --- LOAD TRUSTED AUTHORITY KEY (Admin Public Key) ---
# In a real app, this key would be embedded in the code or a secure file.
# We try to load it from users.json for this demo.
TRUSTED_ROOT_KEY = None
if os.path.exists("users.json"):
    try:
        with open("users.json", "r") as f:
            TRUSTED_ROOT_KEY = json.load(f)["admin"]["public_key"]
    except: pass

# --- STATE ---
sock = None
session_id = None
shared_key_hex = None
client_priv = None

# --- UI HELPERS ---
def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_header(title, subtitle=""):
    clear_screen()
    print("\033[96m" + "=" * 60 + "\033[0m")
    print(f"\033[1m{title.center(60)}\033[0m")
    if subtitle:
        print(f"{subtitle.center(60)}")
    print("\033[96m" + "=" * 60 + "\033[0m")

def print_status(type, message):
    if type == "success":
        print(f"\033[92m[SUCCESS]\033[0m {message}")
    elif type == "error":
        print(f"\033[91m[ERROR]\033[0m   {message}")
    elif type == "info":
        print(f"\033[93m[INFO]\033[0m    {message}")
    elif type == "secure":
        print(f"\033[95m[SECURE]\033[0m  {message}")

# --- CERTIFICATE VERIFICATION LOGIC ---
def verify_server_certificate(cert, session_id):
    
    
    if not TRUSTED_ROOT_KEY:
        print_status("error", "Root Authority Key not found! Cannot verify server.")
        return False

    try:
       
        payload_str = f"SESSION:{session_id}|EXP:{cert['valid_until']}"
        
        # B. Verify Signature
        key = RSA.import_key(TRUSTED_ROOT_KEY)
        h = SHA256.new(payload_str.encode('utf-8'))
        sig_bytes = bytes.fromhex(cert['signature'])
        
        pkcs1_15.new(key).verify(h, sig_bytes) 
        
        
        expiry_dt = datetime.fromisoformat(cert['valid_until'])
        if datetime.now(timezone.utc) > expiry_dt:
            print_status("error", "Certificate has EXPIRED.")
            return False
            
        return True 
        
    except (ValueError, TypeError) as e:
        print_status("error", f"Signature Verification Failed: {e}")
        return False
    except Exception as e:
        print_status("error", f"Certificate Error: {e}")
        return False

# --- NETWORK & CRYPTO LOGIC ---
def do_handshake():
    global sock, session_id, shared_key_hex, client_priv
    print_status("info", "Initiating secure handshake...")
    
    # 1. Generate DH Keys
    client_priv = secrets.randbelow(DH_P - 2) + 2
    client_pub_hex = hex(pow(DH_G, client_priv, DH_P))
    
    # 2. Send Hello
    send_json(sock, {"type":"HANDSHAKE_INIT","client_pub": client_pub_hex})
    
    # 3. Receive Server Response
    resp = recv_json(sock)
    if not resp:
        raise ConnectionError("Empty response from server")
    
    session_id = resp["session_id"]
    
    # --- STEP 4: VERIFY CERTIFICATE (The Security Gate) ---
    if "certificate" in resp:
        print_status("info", "Verifying Server Identity...")
        cert = resp["certificate"]
        
        if verify_server_certificate(cert, session_id):
            print_status("success", "Server Identity VERIFIED. Connection Trusted.")
            print(f"          Expires: {cert['valid_until']}")
        else:
            print_status("error", "SECURITY ALERT: Server Verification Failed!")
            print("          The server may be an imposter or the certificate is invalid.")
            sock.close()
            sys.exit(1) # Abort immediately
    else:
        print_status("error", "No Certificate received! Connection Insecure.")
        sock.close()
        sys.exit(1)
    # -----------------------------------------------------

  
    shared_key_hex = hex(pow(int(resp["server_pub"], 16), client_priv, DH_P))[2:]
    print_status("secure", "Handshake complete. Channel encrypted.")
    time.sleep(1)

def rotate_keys():
    global shared_key_hex, client_priv
    print_status("secure", "Rotating encryption keys for forward secrecy...")
    client_priv = secrets.randbelow(DH_P - 2) + 2
    pub = hex(pow(DH_G, client_priv, DH_P))
    
    send_json(sock, {"type":"KEY_ROTATION", "session_id": session_id, "client_new_pub": pub})
    resp = recv_json(sock)
    
    shared_key_hex = hex(pow(int(resp["server_new_pub"], 16), client_priv, DH_P))[2:]
    print_status("secure", "Keys rotated successfully.")

def send_secure(payload):
    aad = {"session_id": session_id, "ts": datetime.now(timezone.utc).isoformat()}
    try:
        send_json(sock, {"type":"SECURE", "session_id": session_id, 
                         "envelope": aead_encrypt(shared_key_hex, payload, aad), "aad": aad})
        resp = recv_json(sock)
        

        if resp.get("type") == "SECURE_REPLY":
             # Need to decrypt to check if it's an error message inside
             decrypted = aead_decrypt(shared_key_hex, resp["envelope"], {"session_id": session_id})
             if decrypted.get("message") == "Certificate Expired":
                 print_status("error", "Session Certificate Expired. Disconnecting.")
                 sys.exit(0)
             return decrypted

        if resp.get("type") == "KEY_ROTATION_REQUIRED":
            rotate_keys()
            return send_secure(payload) 
            
        return aead_decrypt(shared_key_hex, resp["envelope"], {"session_id": session_id})
    except Exception as e:
        return {"status": "error", "message": str(e)}


def main():
    global sock
    print_header("SECURE TICKET LEDGER CLIENT", "v.0 - Certified & Encrypted")
    
    if not TRUSTED_ROOT_KEY:
        print_status("error", "MISSING AUTHORITY KEY: Ensure 'users.json' is in this folder.")
        print("          (In a real app, this public key would be built-in)")
        return

    try:
        sock = socket.create_connection((SERVER_HOST, SERVER_PORT))
        do_handshake()
    except ConnectionRefusedError:
        print_status("error", "Could not connect to server. Is it running?")
        return
    except Exception as e:
        print_status("error", f"Connection Error: {e}")
        return

    print("\n--- AUTHENTICATION ---")
    u = input("Username: ")
    p = input("Password: ")
    
    res = send_secure({"action":"login", "username":u, "password":p})
    
    if res.get("status") != "success":
        print_status("error", "Authentication Failed. Access Denied.")
        return
        
    role = res["role"].upper()
    user_display = u.capitalize()

    
    while True:
        print_header("DASHBOARD", f"User: {user_display} | Role: {role}")
        print(" [1] Issue New Ticket")
        print(" [2] View Ticket Ledger")
        print(" [3] Search Ticket")
        print(" [4] Revoke Ticket (Admin Only)")
        print(" [5] Verify Blockchain Integrity")
        print(" [6] Exit System")
        print("-" * 60)
        
        c = input("Select Option > ")

        if c == "1":
            print("\n--- ISSUE TICKET ---")
            buyer = input("Buyer Name/ID : ")
            event = input("Event Name    : ")
            seat  = input("Seat Number   : ")
            price = input("Price         : ") 
            
            if not buyer or not event or not seat:
                print_status("error", "All fields are required.")
            else:
                resp = send_secure({"action":"issue_ticket", "buyer":buyer, "event":event, "seat":seat, "price":price})
                if resp["status"] == "success":
                    print_status("success", f"Ticket issued! Block Index: {resp['block_index']}")
                else:
                    print_status("error", f"Issue Failed: {resp.get('message')}")
            input("\nPress Enter to return...")

        elif c == "2":
            resp = send_secure({"action":"view_tickets"})
            print_header("TICKET LEDGER", "Blockchain Records")
            tickets = resp.get("tickets", [])
            
            if not tickets:
                print("No tickets found in the ledger.")
            else:
                print(f"{'ID':<4} | {'TIMESTAMP':<20} | {'ISSUER':<25} | {'BUYER':<10} | {'DETAILS'}")
                print("-" * 90)
                for t in tickets:
                    ts = t['timestamp'][:19].replace('T', ' ')
                    print(f"{t['index']:<4} | {ts:<20} | {t['issuer']:<25} | {t['buyer']:<10} | {t['ticket']}")
            input("\nPress Enter to return...")
        
        elif c == "3":
            print("\n--- SEARCH TICKET ---")
            query = input("Enter search query (Buyer, Event, or Seat): ")
            resp = send_secure({"action":"search_ticket", "query": query})
            
            print_header("SEARCH RESULTS", f"Query: '{query}'")
            results = resp.get("results", [])
            
            if not results:
                print_status("info", "No matching tickets found.")
            else:
                print(f"{'ID':<4} | {'TIMESTAMP':<20} | {'ISSUER':<20} | {'BUYER':<10} | {'DETAILS'}")
                print("-" * 80)
                for t in results:
                    ts = t['timestamp'][:19].replace('T', ' ')
                    print(f"{t['index']:<4} | {ts:<20} | {t['issuer']:<20} | {t['buyer']:<10} | {t['ticket']}")
            input("\nPress Enter to return...")

        elif c == "4":
            print("\n--- REVOKE TICKET ---")
            idx = input("Enter Block Index to Revoke: ")
            resp = send_secure({"action":"revoke_ticket", "index": idx})
            if resp["status"] == "success":
                print_status("success", f"Block {idx} has been revoked and removed from chain.")
            else:
                print_status("error", f"Revocation failed: {resp.get('message')}")
            input("\nPress Enter to return...")

        elif c == "5":
            print("\n--- INTEGRITY CHECK ---")
            print_status("info", "Requesting blockchain verification from server...")
            resp = send_secure({"action":"verify_chain"})
            if resp.get("valid"):
                print_status("success", "Blockchain Integrity Verified. No tampering detected.")
            else:
                print_status("error", "INTEGRITY CHECK FAILED! Blockchain may be corrupted.")
            input("\nPress Enter to return...")

        elif c == "6":
            print_status("info", "Closing secure session...")
            send_secure({"action":"logout"})
            break
            
    sock.close()

if __name__ == "__main__":
    main()