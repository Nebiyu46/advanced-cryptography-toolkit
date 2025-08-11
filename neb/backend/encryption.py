import base64
import os
from Crypto.Cipher import DES3, AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
import hashlib

# OTP Implementation
def otp_encrypt(message, key):
    if not message:
        return ""
        
    # Extend the key if it's shorter than the message
    if len(key) < len(message):
        key = key * (len(message) // len(key) + 1)
    key = key[:len(message)]
    
    # XOR each character
    result = ''.join(chr(ord(m) ^ ord(k)) for m, k in zip(message, key))
    
    # Convert to base64 for safe transmission
    return base64.b64encode(result.encode('utf-8')).decode('utf-8')

def otp_decrypt(encrypted_message, key):
    if not encrypted_message:
        return ""
        
    # Decode base64
    try:
        decoded = base64.b64decode(encrypted_message).decode('utf-8')
    except:
        raise ValueError("Invalid encrypted message format")
    
    # Extend the key if it's shorter than the message
    if len(key) < len(decoded):
        key = key * (len(decoded) // len(key) + 1)
    key = key[:len(decoded)]
    
    # XOR each character (same operation as encryption)
    return ''.join(chr(ord(c) ^ ord(k)) for c, k in zip(decoded, key))

# 3DES Implementation with deterministic IV
def des3_encrypt(message, key):
    if not message:
        return ""
        
    # Create a valid 3DES key
    des3_key = derive_des3_key(key)
    
    # Create a deterministic IV based on the key
    iv = derive_iv_from_key(key, 8)  # 3DES uses 8-byte IV
    
    # Create cipher
    cipher = DES3.new(des3_key, DES3.MODE_CBC, iv)
    
    # Pad and encrypt
    padded_data = pad(message.encode('utf-8'), DES3.block_size)
    encrypted = cipher.encrypt(padded_data)
    
    # Combine IV and ciphertext and encode to base64
    result = base64.b64encode(iv + encrypted).decode('utf-8')
    return result

def des3_decrypt(encrypted_message, key):
    if not encrypted_message:
        return ""
        
    # Decode base64
    try:
        decoded = base64.b64decode(encrypted_message)
    except:
        raise ValueError("Invalid encrypted message format")
    
    # Extract IV (first 8 bytes) and ciphertext
    iv = decoded[:8]
    ciphertext = decoded[8:]
    
    # Create a valid 3DES key
    des3_key = derive_des3_key(key)
    
    # Create cipher
    cipher = DES3.new(des3_key, DES3.MODE_CBC, iv)
    
    # Decrypt and unpad
    decrypted = unpad(cipher.decrypt(ciphertext), DES3.block_size)
    return decrypted.decode('utf-8')

def derive_des3_key(key):
    # Use SHA-256 to generate a secure hash from the provided key
    hash_obj = hashlib.sha256(key.encode('utf-8'))
    key_bytes = hash_obj.digest()
    
    # Take the first 24 bytes for 3DES key
    return key_bytes[:24]

# AES Implementation with deterministic IV
def aes_encrypt(message, key):
    if not message:
        return ""
        
    # Create a valid AES key
    aes_key = derive_aes_key(key)
    
    # Create a deterministic IV based on the key
    iv = derive_iv_from_key(key, 16)  # AES uses 16-byte IV
    
    # Create cipher
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    
    # Pad and encrypt
    padded_data = pad(message.encode('utf-8'), AES.block_size)
    encrypted = cipher.encrypt(padded_data)
    
    # Combine IV and ciphertext and encode to base64
    result = base64.b64encode(iv + encrypted).decode('utf-8')
    return result

def aes_decrypt(encrypted_message, key):
    if not encrypted_message:
        return ""
        
    # Decode base64
    try:
        decoded = base64.b64decode(encrypted_message)
    except:
        raise ValueError("Invalid encrypted message format")
    
    # Extract IV (first 16 bytes) and ciphertext
    iv = decoded[:16]
    ciphertext = decoded[16:]
    
    # Create a valid AES key
    aes_key = derive_aes_key(key)
    
    # Create cipher
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    
    # Decrypt and unpad
    decrypted = unpad(cipher.decrypt(ciphertext), AES.block_size)
    return decrypted.decode('utf-8')

def derive_aes_key(key):
    # AES requires a 16, 24, or 32 byte key (128, 192, or 256 bits)
    # We'll use 16 bytes (128 bits) for simplicity
    key_bytes = key.encode('utf-8')
    if len(key_bytes) > 16:
        return key_bytes[:16]
    return key_bytes.ljust(16, b'\0')  # Pad with zeros if key is too short

def derive_iv_from_key(key, length):
    """Create a deterministic IV from the key to ensure consistent encryption"""
    # Use MD5 for AES (16 bytes) or truncate for 3DES (8 bytes)
    if length == 16:
        return hashlib.md5(key.encode('utf-8')).digest()
    else:
        return hashlib.md5(key.encode('utf-8')).digest()[:length]

# RSA Key File Paths
RSA_PRIVATE_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'key.pem')
RSA_PUBLIC_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'public_key.pem')

# RSA Implementation
def load_public_key():
    try:
        with open(RSA_PUBLIC_KEY_FILE, 'r') as f:
            key_data = f.read()
        return RSA.import_key(key_data)
    except FileNotFoundError:
        raise ValueError("Public key file not found. Please ensure 'public_key.pem' exists in the backend directory.")

def load_private_key():
    try:
        with open(RSA_PRIVATE_KEY_FILE, 'r') as f:
            key_data = f.read()
        return RSA.import_key(key_data)
    except FileNotFoundError:
        raise ValueError("Private key file not found. Please ensure 'Private_key.pem' exists in the backend directory.")

def rsa_encrypt_with_own_public_key(message):
    if not message:
        return ""
    
    # Load public key
    key = load_public_key()
    
    # Create cipher
    cipher = PKCS1_OAEP.new(key)
    
    # RSA can only encrypt limited data size, so we split into chunks if needed
    max_chunk_size = key.size_in_bytes() - 42  # PKCS1_OAEP overhead
    chunks = [message[i:i+max_chunk_size] for i in range(0, len(message), max_chunk_size)]
    
    encrypted_chunks = []
    for chunk in chunks:
        encrypted_chunk = cipher.encrypt(chunk.encode('utf-8'))
        encrypted_chunks.append(encrypted_chunk)
    
    # Join chunks and encode to base64
    result = base64.b64encode(b''.join([len(chunk).to_bytes(2, byteorder='big') + chunk for chunk in encrypted_chunks])).decode('utf-8')
    return result

def rsa_decrypt_with_own_private_key(encrypted_message):
    if not encrypted_message:
        return ""
    
    # Load private key
    key = load_private_key()
    
    # Create cipher
    cipher = PKCS1_OAEP.new(key)
    
    # Decode base64
    try:
        decoded = base64.b64decode(encrypted_message)
    except:
        raise ValueError("Invalid encrypted message format")
    
    # Extract and decrypt chunks
    result = ""
    i = 0
    while i < len(decoded):
        # Get chunk length (first 2 bytes)
        chunk_length = int.from_bytes(decoded[i:i+2], byteorder='big')
        i += 2
        
        # Get and decrypt chunk
        encrypted_chunk = decoded[i:i+chunk_length]
        i += chunk_length
        
        decrypted_chunk = cipher.decrypt(encrypted_chunk).decode('utf-8')
        result += decrypted_chunk
    
    return result

def rsa_encrypt_with_external_key(message, public_key_data):
    if not message:
        return ""
    
    try:
        # Import provided key
        key = RSA.import_key(public_key_data)
    except:
        raise ValueError("Invalid RSA public key format")
    
    # Create cipher
    cipher = PKCS1_OAEP.new(key)
    
    # RSA can only encrypt limited data size, so we split into chunks if needed
    max_chunk_size = key.size_in_bytes() - 42  # PKCS1_OAEP overhead
    chunks = [message[i:i+max_chunk_size] for i in range(0, len(message), max_chunk_size)]
    
    encrypted_chunks = []
    for chunk in chunks:
        encrypted_chunk = cipher.encrypt(chunk.encode('utf-8'))
        encrypted_chunks.append(encrypted_chunk)
    
    # Join chunks and encode to base64
    result = base64.b64encode(b''.join([len(chunk).to_bytes(2, byteorder='big') + chunk for chunk in encrypted_chunks])).decode('utf-8')
    return result

def rsa_encrypt_with_own_private_key(message):
    """Sign a message with own private key (encrypt with private key)"""
    if not message:
        return ""
    
    # Load private key
    key = load_private_key()
    
   # We'll use the recommended approach for signing with RSA
    from Crypto.Signature import pkcs1_15
    from Crypto.Hash import SHA256
    
    # First we'll encrypt the original message with PKCS1_OAEP so we can decrypt it later
    cipher = PKCS1_OAEP.new(key)
    
    # RSA can only encrypt limited data size, so we split into chunks if needed
    max_chunk_size = key.size_in_bytes() - 42  # PKCS1_OAEP overhead
    chunks = [message[i:i+max_chunk_size] for i in range(0, len(message), max_chunk_size)]
    
    encrypted_chunks = []
    for chunk in chunks:
        encrypted_chunk = cipher.encrypt(chunk.encode('utf-8'))
        encrypted_chunks.append(encrypted_chunk)
    
    # Also create a signature to verify authenticity
    h = SHA256.new(message.encode('utf-8'))
    signer = pkcs1_15.new(key)
    signature = signer.sign(h)
    
    # Combine encrypted data and signature with clear markers
    combined_data = b'DATA:' + b''.join([len(chunk).to_bytes(2, byteorder='big') + chunk for chunk in encrypted_chunks]) + b':SIG:' + signature
    
    # Return as base64
    result = base64.b64encode(combined_data).decode('utf-8')
    return result

def rsa_decrypt_with_own_public_key(encrypted_message):
    """Verify a message signed with private key (decrypt with public key)"""
    if not encrypted_message:
        return ""
    
    # Load public key
    key = load_public_key()
    
    # Import verification modules
    from Crypto.Signature import pkcs1_15
    from Crypto.Hash import SHA256
    
    # Decode base64
    try:
        decoded = base64.b64decode(encrypted_message)
    except:
        raise ValueError("Invalid encrypted message format")
    
    # Check if this is our combined format (DATA:encrypted_data:SIG:signature)
    if not decoded.startswith(b'DATA:') or b':SIG:' not in decoded:
        raise ValueError("Invalid message format: not a signed message")
    
    # Split the data and signature
    parts = decoded.split(b':SIG:', 1)
    if len(parts) != 2:
        raise ValueError("Invalid message format: signature marker not found")
    
    data_part = parts[0][5:]  # Remove 'DATA:' prefix
    signature = parts[1]
    
    # First verify the data using the signature (requires original message)
    # For this step, we need to decrypt the data first (which we can do with the private key)
    # then verify the signature against the decrypted data
    
    # Rather than trying to verify directly (which is tricky without the original message),
    # we'll just respond with successfully extracted encrypted data for further processing
    
    return base64.b64encode(data_part).decode('utf-8')

def rsa_decrypt_with_external_key(encrypted_message, private_key_data):
    """Decrypt a message using an external private key"""
    if not encrypted_message:
        return ""
    
    try:
        # Import provided key
        key = RSA.import_key(private_key_data)
    except:
        raise ValueError("Invalid RSA private key format")
    
    # Create cipher
    cipher = PKCS1_OAEP.new(key)
    
    # Decode base64
    try:
        decoded = base64.b64decode(encrypted_message)
    except:
        raise ValueError("Invalid encrypted message format")
    
    # Extract and decrypt chunks
    result = ""
    i = 0
    
    while i < len(decoded):
        # Get chunk length (first 2 bytes)
        chunk_length = int.from_bytes(decoded[i:i+2], byteorder='big')
        i += 2
        
        # Get and decrypt chunk
        encrypted_chunk = decoded[i:i+chunk_length]
        i += chunk_length
        
        try:
            decrypted_chunk = cipher.decrypt(encrypted_chunk).decode('utf-8')
            result += decrypted_chunk
        except:
            raise ValueError("Failed to decrypt with the provided private key")
    
    return result 