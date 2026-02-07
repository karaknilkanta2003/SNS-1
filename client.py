"""
Honest Client Implementation
Follows protocol correctly and exchanges data with server
Supports multiple concurrent clients
"""

import socket
import struct
import time
import threading
import sys
from protocol_fsm import *


class HonestClient:
    """
    Honest client that follows the protocol correctly
    """
    
    def __init__(self, client_id: int, master_key: bytes, server_host='127.0.0.1', server_port=5000):
        """
        Initialize honest client
        
        Args:
            client_id: Client identifier (1-255)
            master_key: 16-byte pre-shared master key
            server_host: Server hostname
            server_port: Server port
        """
        self.client_id = client_id
        self.master_key = master_key
        self.server_host = server_host
        self.server_port = server_port
        self.fsm = ProtocolFSM(master_key, client_id, is_server=False)
        self.socket = None
    
    def connect(self):
        """Connect to server and perform handshake"""
        try:
            # Connect to server
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.server_host, self.server_port))
            print(f"[CLIENT {self.client_id}] Connected to server")
            
            # Send HELLO
            hello_msg = self.fsm.create_message(
                Opcode.CLIENT_HELLO,
                b"HELLO",
                Direction.CLIENT_TO_SERVER
            )
            self.socket.sendall(hello_msg)
            print(f"[CLIENT {self.client_id}] Sent CLIENT_HELLO")
            
            # Receive CHALLENGE
            response = self.socket.recv(4096)
            opcode, plaintext = self.fsm.verify_and_decrypt(
                response,
                Direction.SERVER_TO_CLIENT
            )
            
            if opcode == Opcode.SERVER_CHALLENGE:
                print(f"[CLIENT {self.client_id}] Received SERVER_CHALLENGE: {plaintext.decode()}")
                self.fsm.transition_to_active()
                print(f"[CLIENT {self.client_id}] Handshake complete, entering ACTIVE phase")
                return True
            else:
                print(f"[CLIENT {self.client_id}] Unexpected response: {opcode}")
                return False
        
        except Exception as e:
            print(f"[CLIENT {self.client_id}] Connection failed: {e}")
            return False
    
    def send_data(self, value: float):
        """
        Send data to server
        
        Args:
            value: Numeric value to send
        """
        try:
            # Pack data
            data = struct.pack('!d', value)
            
            # Create message
            message = self.fsm.create_message(
                Opcode.CLIENT_DATA,
                data,
                Direction.CLIENT_TO_SERVER
            )
            
            # Send
            self.socket.sendall(message)
            print(f"[CLIENT {self.client_id}] Sent data: {value}")
            
            # Receive response
            response = self.socket.recv(4096)
            opcode, plaintext = self.fsm.verify_and_decrypt(
                response,
                Direction.SERVER_TO_CLIENT
            )
            
            if opcode == Opcode.SERVER_AGGR_RESPONSE:
                # Parse aggregated result
                aggregated = struct.unpack('!d', plaintext[:8])[0]
                message = plaintext[8:].decode()
                print(f"[CLIENT {self.client_id}] Received aggregated result: {aggregated} {message}")
                return aggregated
            else:
                print(f"[CLIENT {self.client_id}] Unexpected response: {opcode}")
                return None
        
        except Exception as e:
            print(f"[CLIENT {self.client_id}] Error sending data: {e}")
            self.fsm.terminate()
            return None
    
    def disconnect(self):
        """Disconnect from server"""
        if self.socket:
            self.socket.close()
            print(f"[CLIENT {self.client_id}] Disconnected")
    
    def run_demo(self, num_rounds=3):
        """
        Run demonstration with multiple data exchanges
        
        Args:
            num_rounds: Number of rounds to execute
        """
        if not self.connect():
            return
        
        try:
            for i in range(num_rounds):
                # Send random data
                value = (self.client_id * 10.0) + i
                self.send_data(value)
                time.sleep(0.5)
        
        finally:
            self.disconnect()


def run_client(client_id, master_key, num_rounds=5):
    """
    Run a single client in a thread
    
    Args:
        client_id: Client identifier
        master_key: Pre-shared master key
        num_rounds: Number of data rounds
    """
    client = HonestClient(client_id, master_key)
    client.run_demo(num_rounds)


def run_multiple_clients(num_clients=3, num_rounds=5):
    """
    Run multiple clients concurrently
    
    Args:
        num_clients: Number of concurrent clients (1-5)
        num_rounds: Number of rounds per client
    """
    # Pre-shared keys for each client
    master_keys = {
        1: b'ClientKey1234567',
        2: b'ClientKey2345678',
        3: b'ClientKey3456789',
        4: b'ClientKey4567890',
        5: b'ClientKey5678901',
    }
    
    threads = []
    
    print(f"\n{'='*60}")
    print(f"Starting {num_clients} concurrent clients")
    print(f"{'='*60}\n")
    
    # Create and start threads for each client
    for i in range(1, num_clients + 1):
        if i not in master_keys:
            print(f"[WARNING] No master key for client {i}")
            continue
        
        thread = threading.Thread(
            target=run_client,
            args=(i, master_keys[i], num_rounds),
            name=f"Client-{i}"
        )
        threads.append(thread)
        thread.start()
        time.sleep(0.1)  # Small delay to stagger connection attempts
    
    # Wait for all clients to complete
    for thread in threads:
        thread.join()
    
    print(f"\n{'='*60}")
    print(f"All {num_clients} clients completed")
    print(f"{'='*60}\n")


if __name__ == '__main__':
    # Pre-shared keys for each client
    master_keys = {
        1: b'ClientKey1234567',
        2: b'ClientKey2345678',
        3: b'ClientKey3456789',
        4: b'ClientKey4567890',
        5: b'ClientKey5678901',
    }
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        # Run single client with specified ID (for running in separate terminals)
        try:
            client_id = int(sys.argv[1])
            num_rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 5
            
            if client_id not in master_keys:
                print(f"Error: Invalid client_id {client_id}. Must be 1-5.")
                sys.exit(1)
            
            print(f"\n{'='*60}")
            print(f"Running Client {client_id} (can run simultaneously in other terminals)")
            print(f"{'='*60}\n")
            
            client = HonestClient(client_id, master_keys[client_id])
            client.run_demo(num_rounds)
            
        except ValueError:
            print("Usage: python3 client.py [client_id] [num_rounds]")
            print("  client_id: 1-5 (required)")
            print("  num_rounds: number of data exchanges (optional, default=5)")
            print("\nExample: python3 client.py 1 10")
            sys.exit(1)
    else:
        # No arguments: run multiple clients in threads (old behavior)
        print("\nNo client ID specified. Running 3 clients in threads...")
        print("To run in separate terminals, use: python3 client.py <client_id>\n")
        run_multiple_clients(num_clients=3, num_rounds=5)
