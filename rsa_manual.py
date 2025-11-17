"""
RSA Manual Implementation - No External Crypto Libraries
Implements RSA encryption/decryption with large prime numbers (256-bit)
"""

import random
import secrets


def is_prime_miller_rabin(n, k=40):
    """
    Miller-Rabin primality test.
    Tests if n is prime with k rounds (higher k = more accuracy).
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True


def generate_large_prime(bits=256):
    """
    Generate a large prime number with specified bit length.
    Uses cryptographically secure random generation.
    """
    while True:
        # Generate random odd number with correct bit length
        candidate = secrets.randbits(bits)
        # Ensure it's odd and has the correct bit length
        candidate |= (1 << bits - 1) | 1
        
        if is_prime_miller_rabin(candidate):
            return candidate


def gcd(a, b):
    """Calculate Greatest Common Divisor using Euclidean algorithm."""
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a, b):
    """
    Extended Euclidean Algorithm.
    Returns (gcd, x, y) such that a*x + b*y = gcd(a, b)
    """
    if a == 0:
        return b, 0, 1
    
    gcd_val, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    
    return gcd_val, x, y


def mod_inverse(a, m):
    """
    Calculate modular multiplicative inverse of a modulo m.
    Returns x such that (a * x) % m = 1
    """
    gcd_val, x, _ = extended_gcd(a, m)
    
    if gcd_val != 1:
        raise ValueError("Modular inverse does not exist")
    
    return (x % m + m) % m


def generate_keypair(bits=256):
    """
    Generate RSA public and private key pair.
    
    Returns:
        ((e, n), (d, n)) - public key and private key
    """
    # Generate two large distinct primes
    print(f"Generating {bits}-bit prime p...")
    p = generate_large_prime(bits)
    
    print(f"Generating {bits}-bit prime q...")
    q = generate_large_prime(bits)
    
    # Ensure p != q
    while p == q:
        q = generate_large_prime(bits)
    
    # Calculate n = p * q
    n = p * q
    
    # Calculate Euler's totient: φ(n) = (p-1)(q-1)
    phi = (p - 1) * (q - 1)
    
    # Choose e such that 1 < e < φ(n) and gcd(e, φ(n)) = 1
    # Common choice is 65537 (0x10001) for efficiency
    e = 65537
    
    # Ensure e is coprime to phi
    while gcd(e, phi) != 1:
        e = random.randrange(2, phi)
    
    # Calculate d = e^(-1) mod φ(n)
    d = mod_inverse(e, phi)
    
    # Public key: (e, n), Private key: (d, n)
    return ((e, n), (d, n))


def mod_exp(base, exponent, modulus):
    """
    Modular exponentiation: (base^exponent) % modulus
    Uses built-in pow for efficiency (it uses fast exponentiation).
    """
    return pow(base, exponent, modulus)


def encrypt_rsa(public_key, plaintext_int):
    """
    Encrypt an integer using RSA public key.
    
    Args:
        public_key: (e, n) tuple
        plaintext_int: integer to encrypt (must be < n)
    
    Returns:
        encrypted integer
    """
    e, n = public_key
    
    if plaintext_int >= n:
        raise ValueError(f"Plaintext integer ({plaintext_int}) must be smaller than n ({n})")
    
    return mod_exp(plaintext_int, e, n)


def decrypt_rsa(private_key, ciphertext_int):
    """
    Decrypt an integer using RSA private key.
    
    Args:
        private_key: (d, n) tuple
        ciphertext_int: encrypted integer to decrypt
    
    Returns:
        decrypted integer
    """
    d, n = private_key
    return mod_exp(ciphertext_int, d, n)


def string_to_int(s):
    """
    Convert string to integer for RSA encryption.
    Uses UTF-8 encoding.
    """
    return int.from_bytes(s.encode('utf-8'), byteorder='big')


def int_to_string(n):
    """
    Convert integer back to string after RSA decryption.
    """
    # Calculate the number of bytes needed
    byte_length = (n.bit_length() + 7) // 8
    return n.to_bytes(byte_length, byteorder='big').decode('utf-8')


def encrypt_string(public_key, plaintext):
    """
    Encrypt a string using RSA.
    
    Args:
        public_key: (e, n) tuple
        plaintext: string to encrypt
    
    Returns:
        encrypted integer
    """
    plaintext_int = string_to_int(plaintext)
    return encrypt_rsa(public_key, plaintext_int)


def decrypt_string(private_key, ciphertext_int):
    """
    Decrypt an integer to string using RSA.
    
    Args:
        private_key: (d, n) tuple
        ciphertext_int: encrypted integer
    
    Returns:
        decrypted string
    """
    plaintext_int = decrypt_rsa(private_key, ciphertext_int)
    return int_to_string(plaintext_int)


def get_key_size_bytes(public_key):
    """
    Get the size in bytes needed to represent encrypted data.
    This is based on the modulus n.
    """
    _, n = public_key
    return (n.bit_length() + 7) // 8


def int_to_bytes_fixed(num, length):
    """
    Convert integer to fixed-length bytes.
    """
    return num.to_bytes(length, byteorder='big')


def bytes_to_int(data):
    """
    Convert bytes to integer.
    """
    return int.from_bytes(data, byteorder='big')


if __name__ == "__main__":
    # Test the RSA implementation
    print("="*60)
    print("RSA Manual Implementation Test")
    print("="*60)
    
    # Generate keys (using 128-bit for faster testing, use 256 in production)
    print("\nGenerating RSA key pair (128-bit for testing)...")
    public_key, private_key = generate_keypair(bits=128)
    
    e, n = public_key
    d, _ = private_key
    
    print(f"\nPublic Key (e, n):")
    print(f"  e = {e}")
    print(f"  n = {n}")
    print(f"  n bit length: {n.bit_length()} bits")
    
    print(f"\nPrivate Key (d, n):")
    print(f"  d = {d}")
    
    # Test string encryption
    test_message = "Hello:12345"
    print(f"\nOriginal message: {test_message}")
    
    # Encrypt
    encrypted_int = encrypt_string(public_key, test_message)
    print(f"Encrypted (int): {encrypted_int}")
    
    # Decrypt
    decrypted = decrypt_string(private_key, encrypted_int)
    print(f"Decrypted: {decrypted}")
    
    print(f"\nSuccess: {test_message == decrypted}")
    
    # Test byte conversion for network transmission
    print(f"\n--- Network Transmission Test ---")
    key_size = get_key_size_bytes(public_key)
    print(f"Key size for transmission: {key_size} bytes")
    
    # Convert to bytes
    encrypted_bytes = int_to_bytes_fixed(encrypted_int, key_size)
    print(f"Encrypted as bytes (length={len(encrypted_bytes)}): {encrypted_bytes.hex()}")
    
    # Convert back from bytes
    received_int = bytes_to_int(encrypted_bytes)
    print(f"Received int: {received_int}")
    
    # Decrypt
    final_message = decrypt_string(private_key, received_int)
    print(f"Final decrypted: {final_message}")
    
    print(f"\nEnd-to-end success: {test_message == final_message}")
    print("="*60)
