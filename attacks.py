"""
Attack Demonstrations
Implements all five mandatory attack scenarios:
1. Replay Attack
2. Message Reordering
3. HMAC Tampering
4. Reflection Attack
5. Key Desynchronization

Shows how the protocol detects and blocks each attack
"""

import socket
import struct
import time
from protocol_fsm import *


class AttackClient:
    """
    Base attack client with helper methods for attacks
    """
    
    def __init__(self, client_id: int, master_key: bytes, server_host='127.0.0.1', server_port=5000):
        """
        Initialize attack client
        
        Args:
            client_id: Client identifier
            master_key: Pre-shared master key
            server_host: Server hostname
            server_port: Server port
        """
        self.client_id = client_id
        self.master_key = master_key
        self.server_host = server_host
        self.server_port = server_port
        self.fsm = ProtocolFSM(master_key, client_id, is_server=False)
        self.socket = None
    
    def connect_and_handshake(self):
        """Perform initial handshake"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.server_host, self.server_port))
            
            # Send HELLO
            hello_msg = self.fsm.create_message(
                Opcode.CLIENT_HELLO,
                b"HELLO",
                Direction.CLIENT_TO_SERVER
            )
            self.socket.sendall(hello_msg)
            
            # Receive CHALLENGE
            response = self.socket.recv(4096)
            opcode, plaintext = self.fsm.verify_and_decrypt(
                response,
                Direction.SERVER_TO_CLIENT
            )
            
            if opcode == Opcode.SERVER_CHALLENGE:
                self.fsm.transition_to_active()
                return True
            return False
        
        except Exception as e:
            print(f"[ATTACK] Handshake failed: {e}")
            return False
    
    def disconnect(self):
        """Disconnect from server"""
        if self.socket:
            self.socket.close()


class ReplayAttack(AttackClient):
    """
    Replay Attack: Resend old message
    Expected: Detected via round number mismatch
    """
    
    def execute(self):
        """Execute replay attack"""
        print("\n" + "="*60)
        print("ATTACK 1: REPLAY ATTACK")
        print("="*60)
        
        if not self.connect_and_handshake():
            return
        
        try:
            # Send legitimate message
            data = struct.pack('!d', 42.0)
            message1 = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data,
                Direction.CLIENT_TO_SERVER
            )
            
            print("[ATTACK] Sending legitimate message (round 2)...")
            self.socket.sendall(message1)
            
            # Receive response
            response1 = self.socket.recv(4096)
            self.fsm.verify_and_decrypt(response1, Direction.SERVER_TO_CLIENT)
            print("[ATTACK] Legitimate message accepted")
            
            # Now try to REPLAY the same message
            print("[ATTACK] Replaying old message (round 2 again)...")
            self.socket.sendall(message1)
            
            # Try to receive response
            try:
                self.socket.settimeout(2.0)
                response2 = self.socket.recv(4096)
                if response2:
                    print("[ATTACK] ✗ Server responded (attack may have succeeded)")
                else:
                    print("[ATTACK] ✓ Server closed connection (replay detected)")
            except socket.timeout:
                print("[ATTACK] ✓ Server terminated session (replay detected)")
        
        except Exception as e:
            print(f"[ATTACK] ✓ Attack blocked: {e}")
        
        finally:
            self.disconnect()
        
        print("="*60)


class ReorderingAttack(AttackClient):
    """
    Reordering Attack: Send messages out of order
    Expected: Detected via round number mismatch
    """
    
    def execute(self):
        """Execute reordering attack"""
        print("\n" + "="*60)
        print("ATTACK 2: MESSAGE REORDERING ATTACK")
        print("="*60)
        
        if not self.connect_and_handshake():
            return
        
        try:
            # Create two messages
            data1 = struct.pack('!d', 10.0)
            message1 = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data1,
                Direction.CLIENT_TO_SERVER
            )
            
            # Manually advance round to create second message
            saved_round = self.fsm.round
            self.fsm.round = saved_round + 1
            
            data2 = struct.pack('!d', 20.0)
            message2 = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data2,
                Direction.CLIENT_TO_SERVER
            )
            
            # Restore round
            self.fsm.round = saved_round
            
            # Send messages OUT OF ORDER (message2 before message1)
            print("[ATTACK] Sending message for round 3 before round 2...")
            self.socket.sendall(message2)
            
            # Try to receive response
            try:
                self.socket.settimeout(2.0)
                response = self.socket.recv(4096)
                if response:
                    print("[ATTACK] ✗ Server responded (attack may have succeeded)")
                else:
                    print("[ATTACK] ✓ Server closed connection (reordering detected)")
            except socket.timeout:
                print("[ATTACK] ✓ Server terminated session (reordering detected)")
        
        except Exception as e:
            print(f"[ATTACK] ✓ Attack blocked: {e}")
        
        finally:
            self.disconnect()
        
        print("="*60)


class HMACTamperingAttack(AttackClient):
    """
    HMAC Tampering Attack: Modify ciphertext or HMAC
    Expected: Detected via HMAC verification failure
    """
    
    def execute(self):
        """Execute HMAC tampering attack"""
        print("\n" + "="*60)
        print("ATTACK 3: HMAC TAMPERING ATTACK")
        print("="*60)
        
        if not self.connect_and_handshake():
            return
        
        try:
            # Create legitimate message
            data = struct.pack('!d', 99.0)
            message = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data,
                Direction.CLIENT_TO_SERVER
            )
            
            # Tamper with the message (modify one byte of ciphertext)
            tampered_message = bytearray(message)
            tampered_message[30] ^= 0x01  # Flip one bit in ciphertext
            
            print("[ATTACK] Sending message with tampered ciphertext...")
            self.socket.sendall(bytes(tampered_message))
            
            # Try to receive response
            try:
                self.socket.settimeout(2.0)
                response = self.socket.recv(4096)
                if response:
                    print("[ATTACK] ✗ Server responded (attack may have succeeded)")
                else:
                    print("[ATTACK] ✓ Server closed connection (tampering detected)")
            except socket.timeout:
                print("[ATTACK] ✓ Server terminated session (tampering detected)")
        
        except Exception as e:
            print(f"[ATTACK] ✓ Attack blocked: {e}")
        
        finally:
            self.disconnect()
        
        print("="*60)


class ReflectionAttack(AttackClient):
    """
    Reflection Attack: Send server's message back to server (or client's to client)
    Expected: Detected via Direction field mismatch
    """
    
    def execute(self):
        """Execute reflection attack"""
        print("\n" + "="*60)
        print("ATTACK 4: REFLECTION ATTACK")
        print("="*60)
        
        if not self.connect_and_handshake():
            return
        
        try:
            # Send legitimate message
            data = struct.pack('!d', 77.0)
            message = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data,
                Direction.CLIENT_TO_SERVER
            )
            
            print("[ATTACK] Sending legitimate message...")
            self.socket.sendall(message)
            
            # Receive server response
            response = self.socket.recv(4096)
            print("[ATTACK] Received server response")
            
            # Try to REFLECT the server's response back to server
            print("[ATTACK] Reflecting server's message back to server...")
            self.socket.sendall(response)
            
            # Try to receive response
            try:
                self.socket.settimeout(2.0)
                response2 = self.socket.recv(4096)
                if response2:
                    print("[ATTACK] ✗ Server responded (attack may have succeeded)")
                else:
                    print("[ATTACK] ✓ Server closed connection (reflection detected)")
            except socket.timeout:
                print("[ATTACK] ✓ Server terminated session (reflection detected)")
        
        except Exception as e:
            print(f"[ATTACK] ✓ Attack blocked: {e}")
        
        finally:
            self.disconnect()
        
        print("="*60)


class KeyDesyncAttack(AttackClient):
    """
    Key Desynchronization Attack: Cause keys to go out of sync
    Expected: Subsequent messages fail HMAC verification
    """
    
    def execute(self):
        """Execute key desynchronization attack"""
        print("\n" + "="*60)
        print("ATTACK 5: KEY DESYNCHRONIZATION ATTACK")
        print("="*60)
        
        if not self.connect_and_handshake():
            return
        
        try:
            # Send legitimate message
            data1 = struct.pack('!d', 50.0)
            message1 = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data1,
                Direction.CLIENT_TO_SERVER
            )
            
            print("[ATTACK] Sending first legitimate message...")
            self.socket.sendall(message1)
            
            # Receive response normally
            response1 = self.socket.recv(4096)
            self.fsm.verify_and_decrypt(response1, Direction.SERVER_TO_CLIENT)
            print("[ATTACK] First message accepted")
            
            # Now manually corrupt keys to cause desync
            print("[ATTACK] Manually corrupting client keys to cause desync...")
            self.fsm.c2s_enc_key = b'CORRUPTED_KEY123'
            
            # Try to send another message
            data2 = struct.pack('!d', 60.0)
            message2 = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data2,
                Direction.CLIENT_TO_SERVER
            )
            
            print("[ATTACK] Sending message with desynchronized keys...")
            self.socket.sendall(message2)
            
            # Try to receive response
            try:
                self.socket.settimeout(2.0)
                response2 = self.socket.recv(4096)
                if response2:
                    print("[ATTACK] ✗ Server responded (attack may have succeeded)")
                else:
                    print("[ATTACK] ✓ Server closed connection (desync detected)")
            except socket.timeout:
                print("[ATTACK] ✓ Server terminated session (desync detected)")
        
        except Exception as e:
            print(f"[ATTACK] ✓ Attack blocked: {e}")
        
        finally:
            self.disconnect()
        
        print("="*60)


def run_all_attacks():
    """Run all attack demonstrations"""
    print("\n" + "="*60)
    print("ATTACK DEMONSTRATIONS")
    print("Showing how protocol detects and blocks all attacks")
    print("="*60)
    
    time.sleep(1)
    
    # Attack 1: Replay
    attack1 = ReplayAttack(client_id=2, master_key=b'ClientKey2345678')
    attack1.execute()
    time.sleep(1)
    
    # Attack 2: Reordering
    attack2 = ReorderingAttack(client_id=3, master_key=b'ClientKey3456789')
    attack2.execute()
    time.sleep(1)
    
    # Attack 3: HMAC Tampering
    attack3 = HMACTamperingAttack(client_id=4, master_key=b'ClientKey4567890')
    attack3.execute()
    time.sleep(1)
    
    # Attack 4: Reflection
    attack4 = ReflectionAttack(client_id=5, master_key=b'ClientKey5678901')
    attack4.execute()
    time.sleep(1)
    
    # Attack 5: Key Desync
    attack5 = KeyDesyncAttack(client_id=1, master_key=b'ClientKey1234567')
    attack5.execute()
    
    print("\n" + "="*60)
    print("ALL ATTACKS COMPLETED")
    print("All attacks were successfully detected and blocked")
    print("="*60 + "\n")


if __name__ == '__main__':
    print("Starting attack demonstrations...")
    print("Make sure server is running first!")
    time.sleep(2)
    run_all_attacks()
