import sys
import socket
import logging
import threading
import secrets
import rsa_manual as rsa

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

# Global DES key (K_s) - generated once at startup
GLOBAL_DES_KEY = None

# Server RSA keys
SERVER_PUBLIC_KEY = None
SERVER_PRIVATE_KEY = None
KEY_SIZE_BYTES = None

# List untuk menyimpan semua client yang terhubung
clients = []
clients_lock = threading.Lock()


def generate_global_des_key():
    # Generate 8 random bytes (64 bits) and convert to hex
    key_bytes = secrets.token_bytes(8)
    key_hex = key_bytes.hex().upper()
    return key_hex


def send_encrypted_data(sock, data_int, key_size):
    try:
        data_bytes = rsa.int_to_bytes_fixed(data_int, key_size)
        sock.sendall(data_bytes)
        return True
    except Exception as e:
        logging.error(f"Error sending encrypted data: {e}")
        return False


def receive_encrypted_data(sock, key_size):
    try:
        data_bytes = b''
        while len(data_bytes) < key_size:
            chunk = sock.recv(key_size - len(data_bytes))
            if not chunk:
                raise ConnectionError("Connection closed while receiving data")
            data_bytes += chunk
        return rsa.bytes_to_int(data_bytes)
    except Exception as e:
        logging.error(f"Error receiving encrypted data: {e}")
        return None


def perform_key_distribution(connection, client_address):
    try:
        logging.info(f"Starting key distribution handshake with {client_address}")
        
        logging.info("Step 1: Waiting for E(PU_b, [N_1 || ID_A])...")
        encrypted_step1 = receive_encrypted_data(connection, KEY_SIZE_BYTES)
        if encrypted_step1 is None:
            logging.error("Failed to receive Step 1 data")
            return False
        
        decrypted_step1 = rsa.decrypt_string(SERVER_PRIVATE_KEY, encrypted_step1)
        parts = decrypted_step1.split(':')
        if len(parts) != 2:
            logging.error(f"Invalid Step 1 format: {decrypted_step1}")
            return False
        
        n1, id_a = parts[0], parts[1]
        logging.info(f"Received N1={n1}, ID_A={id_a}")
        
        logging.info("Step 1.5: Receiving client's public key...")
        e_data = b''
        while b'\n' not in e_data:
            chunk = connection.recv(1)
            if not chunk:
                logging.error("Failed to receive client's public key (e)")
                return False
            e_data += chunk
        client_e = int(e_data.decode('utf-8').strip())
        
        n_data = b''
        while b'\n' not in n_data:
            chunk = connection.recv(1)
            if not chunk:
                logging.error("Failed to receive client's public key (n)")
                return False
            n_data += chunk
        client_n = int(n_data.decode('utf-8').strip())
        
        client_public_key = (client_e, client_n)
        client_key_size = rsa.get_key_size_bytes(client_public_key)
        logging.info(f"Received client public key: e={client_e}, n={client_n}")
        
        n2 = str(secrets.randbelow(1000000000))
        logging.info(f"Generated N2={n2}")
        
        logging.info("Step 2: Sending E(PU_a, [N_1 || N_2])...")
        step2_plaintext = f"{n1}:{n2}"
        encrypted_step2 = rsa.encrypt_string(client_public_key, step2_plaintext)
        
        if not send_encrypted_data(connection, encrypted_step2, client_key_size):
            logging.error("Failed to send Step 2 data")
            return False
        
        logging.info("Step 3: Waiting for E(PU_b, [N_2])...")
        encrypted_step3 = receive_encrypted_data(connection, KEY_SIZE_BYTES)
        if encrypted_step3 is None:
            logging.error("Failed to receive Step 3 data")
            return False
        
        decrypted_step3 = rsa.decrypt_string(SERVER_PRIVATE_KEY, encrypted_step3)
        if decrypted_step3 != n2:
            logging.error(f"N2 mismatch! Expected {n2}, got {decrypted_step3}")
            return False
        
        logging.info(f"N2 verified: {n2}")
        
        logging.info("Step 4: Sending E(PU_a, [N_1 || K_s])...")
        step4_plaintext = f"{n1}:{GLOBAL_DES_KEY}"
        encrypted_step4 = rsa.encrypt_string(client_public_key, step4_plaintext)
        
        if not send_encrypted_data(connection, encrypted_step4, client_key_size):
            logging.error("Failed to send Step 4 data")
            return False
        
        logging.info(f"Key distribution successful for {client_address}")
        logging.info(f"Distributed DES key: {GLOBAL_DES_KEY}")
        return True
        
    except Exception as e:
        logging.error(f"Error in key distribution: {e}")
        import traceback
        traceback.print_exc()
        return False


def broadcast(message, sender_connection):
    with clients_lock:
        for client in clients:
            if client != sender_connection:
                try:
                    client.sendall(message)
                except Exception as e:
                    logging.error(f"Error sending to client: {e}")


def handle_client(connection, client_address):
    logging.info(f"Client connected from {client_address}")
    
    try:
        logging.info(f"Sending server public key to {client_address}")
        e, n = SERVER_PUBLIC_KEY
        connection.sendall(f"{e}\n".encode('utf-8'))
        connection.sendall(f"{n}\n".encode('utf-8'))
        
        if not perform_key_distribution(connection, client_address):
            logging.error(f"Key distribution failed for {client_address}")
            connection.close()
            return
        
        with clients_lock:
            clients.append(connection)
        
        welcome = f"Welcome to encrypted chat! You are connected from {client_address}\n".encode()
        connection.sendall(welcome)
        
        while True:
            data = connection.recv(1024)
            if data:
                message = data.decode('utf-8').strip()
                logging.info(f"Received encrypted message from {client_address}")
                
                # Format pesan dengan alamat pengirim dan broadcast ke client lain
                formatted_message = f"[{client_address[0]}:{client_address[1]}]: {message}\n".encode()
                broadcast(formatted_message, connection)
            else:
                # Client disconnect
                logging.info(f"Client {client_address} disconnected")
                break
                
    except Exception as e:
        logging.error(f"Error handling client {client_address}: {e}")
        import traceback
        traceback.print_exc()
    finally:
        # Hapus client dari list dan tutup koneksi
        with clients_lock:
            if connection in clients:
                clients.remove(connection)
        connection.close()
        logging.info(f"Connection closed for {client_address}")


def main():
    global GLOBAL_DES_KEY, SERVER_PUBLIC_KEY, SERVER_PRIVATE_KEY, KEY_SIZE_BYTES
    
    print("="*60)
    print("SECURE CHAT SERVER - Key Distribution Center (KDC)")
    print("="*60)
    
    print("\nGenerating global DES key (K_s)...")
    GLOBAL_DES_KEY = generate_global_des_key()
    print(f"Global DES Key: {GLOBAL_DES_KEY}")
    
    print("\nGenerating server RSA key pair (256-bit)...")
    SERVER_PUBLIC_KEY, SERVER_PRIVATE_KEY = rsa.generate_keypair(bits=256)
    KEY_SIZE_BYTES = rsa.get_key_size_bytes(SERVER_PUBLIC_KEY)
    
    e, n = SERVER_PUBLIC_KEY
    print(f"Server Public Key:")
    print(f"  e = {e}")
    print(f"  n = {n}")
    print(f"  Key size: {KEY_SIZE_BYTES} bytes")
    
    try:
        # Create a TCP/IP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(1.0)

        # Bind socket ke port
        server_address = ('0.0.0.0', 10000)

        logging.info(f"Starting server on {server_address}")
        print(f"\nServer listening on {server_address[0]}:{server_address[1]}")
        print("Waiting for clients to connect...")
        print("="*60)
        
        sock.bind(server_address)
        sock.listen(5)
        
        while True:
            try:
                # Tunggu koneksi dari client
                connection, client_address = sock.accept()
                connection.settimeout(None)
                
                # Buat thread baru untuk handle client ini
                client_thread = threading.Thread(target=handle_client, args=(connection, client_address))
                client_thread.daemon = True
                client_thread.start()
            except socket.timeout:
                continue
            
    except KeyboardInterrupt:
        logging.info("\nServer shutting down...")
    except Exception as ee:
        logging.error(f"ERROR: {str(ee)}")
        import traceback
        traceback.print_exc()
    finally:
        # Close semua client connections
        with clients_lock:
            for client in clients:
                try:
                    client.close()
                except:
                    pass
        logging.info('Closing server socket')
        sock.close()


if __name__ == '__main__':
    main()
