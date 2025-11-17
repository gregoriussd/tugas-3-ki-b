import sys
import socket
import logging
import threading
import subprocess
import secrets
import rsa_manual as rsa

# Set basic logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

# DES_KEY will be received from server
DES_KEY = ""

# Client RSA keys
CLIENT_PUBLIC_KEY = None
CLIENT_PRIVATE_KEY = None
CLIENT_KEY_SIZE_BYTES = None


def encrypt_message(message):
    try:
        result = subprocess.run(
            ['des-encrypt.exe', message, DES_KEY],
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        logging.error(f"Encryption error: {e}")
        return None


def decrypt_message(encrypted_hex):
    try:
        result = subprocess.run(
            ['des-decrypt.exe', encrypted_hex, DES_KEY],
            capture_output=True,
            text=True,
            check=True
        )
        return result.stdout.strip()
    except Exception as e:
        logging.error(f"Decryption error: {e}")
        return "[Decryption failed]"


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


def perform_key_exchange(sock, server_public_key, server_key_size):
    try:
        logging.info("Starting key exchange handshake with server")

        client_id = f"CLIENT_{secrets.randbelow(10000)}"

        n1 = str(secrets.randbelow(1000000000))
        logging.info(f"Generated N1={n1}, ID={client_id}")

        logging.info("Step 1: Sending E(PU_b, [N_1 || ID_A])...")
        step1_plaintext = f"{n1}:{client_id}"
        encrypted_step1 = rsa.encrypt_string(server_public_key, step1_plaintext)

        if not send_encrypted_data(sock, encrypted_step1, server_key_size):
            logging.error("Failed to send Step 1 data")
            return None

        logging.info("Step 1.5: Sending client's public key...")
        e, n = CLIENT_PUBLIC_KEY
        sock.sendall(f"{e}\n".encode('utf-8'))
        sock.sendall(f"{n}\n".encode('utf-8'))

        logging.info("Step 2: Waiting for E(PU_a, [N_1 || N_2])...")
        encrypted_step2 = receive_encrypted_data(sock, CLIENT_KEY_SIZE_BYTES)
        if encrypted_step2 is None:
            logging.error("Failed to receive Step 2 data")
            return None

        decrypted_step2 = rsa.decrypt_string(CLIENT_PRIVATE_KEY, encrypted_step2)
        parts = decrypted_step2.split(':')
        if len(parts) != 2:
            logging.error(f"Invalid Step 2 format: {decrypted_step2}")
            return None

        received_n1, n2 = parts[0], parts[1]
        logging.info(f"Received N1={received_n1}, N2={n2}")

        if received_n1 != n1:
            logging.error(f"N1 mismatch! Expected {n1}, got {received_n1}")
            return None

        logging.info("N1 verified successfully")

        logging.info("Step 3: Sending E(PU_b, [N_2])...")
        encrypted_step3 = rsa.encrypt_string(server_public_key, n2)

        if not send_encrypted_data(sock, encrypted_step3, server_key_size):
            logging.error("Failed to send Step 3 data")
            return None

        logging.info("Step 4: Waiting for E(PU_a, [N_1 || K_s])...")
        encrypted_step4 = receive_encrypted_data(sock, CLIENT_KEY_SIZE_BYTES)
        if encrypted_step4 is None:
            logging.error("Failed to receive Step 4 data")
            return None

        decrypted_step4 = rsa.decrypt_string(CLIENT_PRIVATE_KEY, encrypted_step4)
        parts = decrypted_step4.split(':')
        if len(parts) != 2:
            logging.error(f"Invalid Step 4 format: {decrypted_step4}")
            return None

        final_n1, k_s = parts[0], parts[1]
        logging.info(f"Received final N1={final_n1}, K_s={k_s}")

        if final_n1 != n1:
            logging.error(f"Final N1 mismatch! Expected {n1}, got {final_n1}")
            return None

        logging.info("Key exchange successful!")
        logging.info(f"Received DES key: {k_s}")
        return k_s

    except Exception as e:
        logging.error(f"Error in key exchange: {e}")
        import traceback
        traceback.print_exc()
        return None


def receive_messages(sock):
    while True:
        try:
            data = sock.recv(1024)
            if data:
                message = data.decode('utf-8').strip()

                # Periksa apakah ini pesan terenkripsi dari client lain
                if message.startswith('[') and ']:' in message:
                    # Ekstrak informasi pengirim dan data terenkripsi
                    parts = message.split(']:', 1)
                    if len(parts) == 2:
                        sender = parts[0] + ']'
                        encrypted_hex = parts[1].strip()

                        # Decrypt pesan
                        decrypted = decrypt_message(encrypted_hex)
                        print(f"\r{sender} {decrypted}\nYou: ", end='', flush=True)
                    else:
                        print(f"\r{message}\nYou: ", end='', flush=True)
                else:
                    # Pesan lain dari server (welcome, dll)
                    print(f"\r{message}\nYou: ", end='', flush=True)
            else:
                # Server menutup koneksi
                print("\n[Server closed the connection]")
                break
        except Exception as e:
            print(f"\n[Error receiving message: {e}]")
            break


def main():
    global DES_KEY, CLIENT_PUBLIC_KEY, CLIENT_PRIVATE_KEY, CLIENT_KEY_SIZE_BYTES

    print("="*60)
    print("SECURE CHAT CLIENT - DES Encrypted Chat")
    print("="*60)

    try:
        print("\nGenerating client RSA key pair (256-bit)...")
        CLIENT_PUBLIC_KEY, CLIENT_PRIVATE_KEY = rsa.generate_keypair(bits=256)
        CLIENT_KEY_SIZE_BYTES = rsa.get_key_size_bytes(CLIENT_PUBLIC_KEY)

        e, n = CLIENT_PUBLIC_KEY
        print(f"Client Public Key generated:")
        print(f"  e = {e}")
        print(f"  Key size: {CLIENT_KEY_SIZE_BYTES} bytes")

        print("\nConnecting to server...")

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        server_address = ('localhost', 10000)
        logging.info(f"Connecting to {server_address}")
        sock.connect(server_address)

        print("Connected to server!")

        print("\nReceiving server's public key...")

        e_data = b''
        while b'\n' not in e_data:
            chunk = sock.recv(1)
            if not chunk:
                raise ConnectionError("Failed to receive server's public key (e)")
            e_data += chunk
        server_e = int(e_data.decode('utf-8').strip())

        n_data = b''
        while b'\n' not in n_data:
            chunk = sock.recv(1)
            if not chunk:
                raise ConnectionError("Failed to receive server's public key (n)")
            n_data += chunk
        server_n = int(n_data.decode('utf-8').strip())
        server_public_key = (server_e, server_n)
        server_key_size = rsa.get_key_size_bytes(server_public_key)

        print(f"Server Public Key received:")
        print(f"  e = {server_e}")
        print(f"  n = {server_n}")

        print("\nPerforming RSA key exchange...")
        DES_KEY = perform_key_exchange(sock, server_public_key, server_key_size)

        if DES_KEY is None:
            print("[ERROR] Key exchange failed!")
            sock.close()
            return

        print("="*60)
        print("Successfully received DES key from server!")
        print(f"DES Key: {DES_KEY}")
        print("="*60)
        print("You can now send encrypted messages!")
        print("Type your messages and press Enter to send")
        print("Press Ctrl+C to exit")
        print("="*60)
        print("You: ", end='', flush=True)

        # Start thread untuk menerima pesan
        receive_thread = threading.Thread(target=receive_messages, args=(sock,))
        receive_thread.daemon = True
        receive_thread.start()

        # Main loop untuk mengirim pesan
        while True:
            message = input()
            if message.strip():  # Hanya kirim jika ada isi
                # Encrypt sebelum mengirim
                encrypted = encrypt_message(message)
                if encrypted:
                    logging.info(f"Sending encrypted message (length: {len(encrypted)})")
                    sock.sendall(encrypted.encode('utf-8'))
                    print("You: ", end='', flush=True)
                else:
                    print("[ERROR] Failed to encrypt message")
                    print("You: ", end='', flush=True)
            else:
                print("You: ", end='', flush=True)

    except KeyboardInterrupt:
        print("\n\nDisconnecting from chat...")
    except Exception as ee:
        logging.error(f"ERROR: {str(ee)}")
        import traceback
        traceback.print_exc()
    finally:
        logging.info("Closing connection")
        sock.close()


if __name__ == '__main__':
    main()
