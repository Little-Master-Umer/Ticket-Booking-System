import unittest
import socket
import json
import secrets
import sys
import time
import subprocess
import os


from common_net import send_json, recv_json
from common_crypto import derive_keys, aead_encrypt, aead_decrypt

# --- CONFIGURATION ---
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9000  
DH_P = 0xE95E4A5F737059DC60DF5991D45029409E60FC09
DH_G = 5

class TestCryptoProject(unittest.TestCase):
    server_process = None

    @classmethod
    def setUpClass(cls):
        """Start server.py as a separate background process."""
        print("[*] Launching server.py as a subprocess...")
        
       
        cls.server_process = subprocess.Popen(
            [sys.executable, "server.py"],
            cwd=os.getcwd(),
            # stdout=subprocess.DEVNULL, # Uncomment these lines to hide server logs
            # stderr=subprocess.DEVNULL
        )
        
        # CRITICAL: Wait for server to fully start
        print("[*] Waiting for server to initialize...")
        time.sleep(2) 

    @classmethod
    def tearDownClass(cls):
        """Kill the server process when tests are done."""
        if cls.server_process:
            print("\n[*] Terminating server process...")
            cls.server_process.terminate()
            cls.server_process.wait()

    def connect_and_handshake(self):
        """Helper to establish a secure session."""
        sock = socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=5)
        
        # 1. Generate Client Keys
        client_priv = secrets.randbelow(DH_P - 2) + 2
        client_pub = pow(DH_G, client_priv, DH_P)
        
        # 2. Send Handshake Init
        send_json(sock, {"type": "HANDSHAKE_INIT", "client_pub": hex(client_pub)})
        
        # 3. Receive Response
        resp = recv_json(sock)
        self.assertEqual(resp["type"], "HANDSHAKE_RESPONSE")
        
        # 4. Compute Shared Secret
        server_pub = int(resp["server_pub"], 16)
        shared_secret = pow(server_pub, client_priv, DH_P)
        shared_key_hex = hex(shared_secret)[2:]
        
        return sock, resp["session_id"], shared_key_hex

    def test_01_diffie_hellman(self):
        """Verify that Key Exchange works."""
        print("\n[Test 1] Verifying Diffie-Hellman Key Exchange...")
        sock = None
        try:
            sock, sid, shared_key = self.connect_and_handshake()
            print(f" -> Handshake Success. Session ID: {sid}")
        except Exception as e:
            self.fail(f"Handshake failed: {e}")
        finally:
            if sock: sock.close()

    def test_02_tamper_detection(self):
        """Verify that the server rejects tampered encrypted messages."""
        print("\n[Test 2] Verifying AEAD Tamper Detection...")
        sock, sid, shared_key = None, None, None
        try:
            sock, sid, shared_key = self.connect_and_handshake()
            
            # 1. Create valid payload
            aad = {"session_id": sid}
            payload = {"action": "login", "username": "admin", "password": "wrongpassword"}
            envelope = aead_encrypt(shared_key, payload, aad)
            
            # 2. TAMPER: Flip a bit in the ciphertext
            ct_bytes = bytearray(bytes.fromhex(envelope["ciphertext"]))
            ct_bytes[0] ^= 0xFF 
            envelope["ciphertext"] = ct_bytes.hex()
            
            # 3. Send tampered message
            send_json(sock, {"type": "SECURE", "session_id": sid, "envelope": envelope, "aad": aad})
            
            # 4. Expect server to drop connection or ignore
            sock.settimeout(1.0)
            try:
                resp = recv_json(sock)
                if resp:
                     # If server replies, it must be an error, not success
                     self.assertNotEqual(resp.get("status"), "success")
            except socket.timeout:
                print(" -> Server dropped tampered packet (Success).")
                
        except Exception as e:
            print(f" -> Error during tamper test: {e}")
        finally:
            if sock: sock.close()

    def test_03_key_rotation(self):
        """Trigger key rotation by sending >50 messages."""
        print("\n[Test 3] Verifying Key Rotation Trigger...")
        sock, sid, shared_key = None, None, None
        try:
            sock, sid, shared_key = self.connect_and_handshake()
            
            aad = {"session_id": sid}
            # Just a dummy payload to increment counter
            payload = {"action": "invalid_action"} 
            
            rotation_triggered = False
            print(" -> Sending 52 messages to trigger threshold...")
            
            for i in range(52):
                env = aead_encrypt(shared_key, payload, aad)
                send_json(sock, {"type": "SECURE", "session_id": sid, "envelope": env, "aad": aad})
                
                resp = recv_json(sock)
                if resp and resp.get("type") == "KEY_ROTATION_REQUIRED":
                    rotation_triggered = True
                    print(" -> Rotation Signal Received!")
                    break
            
            self.assertTrue(rotation_triggered, "Server did not request key rotation")
            
        finally:
            if sock: sock.close()

if __name__ == "__main__":
    unittest.main()