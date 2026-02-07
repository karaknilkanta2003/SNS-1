"""
Multi-Client Server with Aggregation
Handles multiple clients with independent FSM states
Aggregates data per round and responds with encrypted results
"""

import socket
import threading
import struct
from protocol_fsm import *


class Server:
    """
    Multi-client server with per-client FSM and data aggregation
    """
    
    def __init__(self, host='127.0.0.1', port=5000):
        """
        Initialize server
        
        Args:
            host: Server host
            port: Server port
        """
        self.host = host
        self.port = port
        self.clients = {}  # client_id -> ProtocolFSM
        self.client_sockets = {}  # client_id -> socket
        self.round_data = {}  # round -> {client_id: data}
        self.lock = threading.Lock()
        self.running = False
        
        # Master keys for each client (pre-shared)
        # In real scenario, each client would have unique key
        self.master_keys = {
            1: b'ClientKey1234567',  # 16 bytes
            2: b'ClientKey2345678',
            3: b'ClientKey3456789',
            4: b'ClientKey4567890',
            5: b'ClientKey5678901',
        }
    
    def start(self):
        """Start server and listen for connections"""
        self.running = True
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)
        
        print(f"[SERVER] Listening on {self.host}:{self.port}")
        
        try:
            while self.running:
                server_socket.settimeout(1.0)
                try:
                    client_socket, addr = server_socket.accept()
                    print(f"[SERVER] Connection from {addr}")
                    
                    # Handle client in new thread
                    thread = threading.Thread(
                        target=self.handle_client,
                        args=(client_socket, addr),
                        daemon=True
                    )
                    thread.start()
                except socket.timeout:
                    continue
        except KeyboardInterrupt:
            print("\n[SERVER] Shutting down...")
        finally:
            server_socket.close()
    
    def handle_client(self, client_socket, addr):
        """
        Handle individual client connection
        
        Args:
            client_socket: Client socket
            addr: Client address
        """
        try:
            # Receive first message to determine client ID
            data = client_socket.recv(4096)
            if not data:
                return
            
            # Parse client ID from header
            if len(data) < 7:
                print(f"[SERVER] Invalid message from {addr}")
                client_socket.close()
                return
            
            client_id = data[1]
            
            # Check if client has master key
            if client_id not in self.master_keys:
                print(f"[SERVER] Unknown client ID {client_id}")
                client_socket.close()
                return
            
            # Initialize FSM for this client
            with self.lock:
                if client_id in self.clients:
                    print(f"[SERVER] Client {client_id} already connected, terminating old session")
                    old_socket = self.client_sockets.get(client_id)
                    if old_socket:
                        old_socket.close()
                
                fsm = ProtocolFSM(self.master_keys[client_id], client_id, is_server=True)
                self.clients[client_id] = fsm
                self.client_sockets[client_id] = client_socket
            
            print(f"[SERVER] Client {client_id} connected from {addr}")
            
            # Process messages
            while True:
                # First message already received
                if data:
                    message = data
                    data = None
                else:
                    message = client_socket.recv(4096)
                    if not message:
                        break
                
                # Process message
                response = self.process_message(client_id, message)
                
                if response:
                    client_socket.sendall(response)
                
                # Check if session terminated
                with self.lock:
                    if client_id in self.clients:
                        if self.clients[client_id].phase == ProtocolPhase.TERMINATED:
                            print(f"[SERVER] Session with client {client_id} terminated")
                            break
                    else:
                        break
        
        except Exception as e:
            print(f"[SERVER] Error handling client: {e}")
        
        finally:
            with self.lock:
                if client_id in self.clients:
                    self.clients[client_id].terminate()
                if client_id in self.client_sockets:
                    del self.client_sockets[client_id]
            
            client_socket.close()
            print(f"[SERVER] Client {client_id} disconnected")
    
    def process_message(self, client_id: int, message: bytes) -> bytes:
        """
        Process received message from client
        
        Args:
            client_id: Client identifier
            message: Received message
        
        Returns:
            Response message (or None)
        """
        with self.lock:
            fsm = self.clients.get(client_id)
            if not fsm:
                return None
            
            try:
                # Verify and decrypt message
                opcode, plaintext = fsm.verify_and_decrypt(
                    message,
                    Direction.CLIENT_TO_SERVER
                )
                
                print(f"[SERVER] Client {client_id}: Received {opcode.name}")
                
                # Handle based on opcode
                if opcode == Opcode.CLIENT_HELLO:
                    # Transition to ACTIVE
                    fsm.transition_to_active()
                    
                    # Send challenge response
                    response_data = b"CHALLENGE_ACCEPTED"
                    response = fsm.create_message(
                        Opcode.SERVER_CHALLENGE,
                        response_data,
                        Direction.SERVER_TO_CLIENT
                    )
                    
                    print(f"[SERVER] Client {client_id}: Sent SERVER_CHALLENGE")
                    return response
                
                elif opcode == Opcode.CLIENT_DATA:
                    # Store data for aggregation
                    current_round = fsm.round - 1  # Already incremented
                    
                    if current_round not in self.round_data:
                        self.round_data[current_round] = {}
                    
                    # Parse numeric data
                    try:
                        value = struct.unpack('!d', plaintext)[0]
                        self.round_data[current_round][client_id] = value
                        print(f"[SERVER] Client {client_id} sent data: {value}")
                    except:
                        self.round_data[current_round][client_id] = plaintext
                    
                    # Aggregate data
                    aggregated = self.aggregate_data(current_round)
                    
                    # Send aggregated response
                    response_data = struct.pack('!d', aggregated) + f" (Round {current_round})".encode()
                    response = fsm.create_message(
                        Opcode.SERVER_AGGR_RESPONSE,
                        response_data,
                        Direction.SERVER_TO_CLIENT
                    )
                    
                    print(f"[SERVER] Client {client_id}: Sent aggregated result {aggregated}")
                    return response
                
                else:
                    print(f"[SERVER] Unexpected opcode: {opcode}")
                    fsm.terminate()
                    return None
            
            except Exception as e:
                print(f"[SERVER] Error processing message from client {client_id}: {e}")
                fsm.terminate()
                return None
    
    def aggregate_data(self, round_num: int) -> float:
        """
        Aggregate data from all clients for a round
        
        Args:
            round_num: Round number
        
        Returns:
            Aggregated value (sum)
        """
        if round_num not in self.round_data:
            return 0.0
        
        total = 0.0
        for client_id, value in self.round_data[round_num].items():
            if isinstance(value, (int, float)):
                total += value
        
        return total


if __name__ == '__main__':
    server = Server()
    server.start()
