from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os
import ssl
from encryption import (
    otp_encrypt, otp_decrypt, 
    des3_encrypt, des3_decrypt, 
    aes_encrypt, aes_decrypt, 
    rsa_encrypt_with_own_public_key, rsa_encrypt_with_own_private_key,
    rsa_decrypt_with_own_private_key, rsa_decrypt_with_own_public_key,
    rsa_encrypt_with_external_key, rsa_decrypt_with_external_key
)

app = Flask(__name__, static_folder=None)
CORS(app)  # Enable CORS for all routes

# Path to frontend directory (relative to the backend directory)
FRONTEND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'frontend')

# Serve static files from the frontend directory
@app.route('/', defaults={'path': ''})
@app.route('/<path:path>')
def serve_frontend(path):
    if path == "":
        return send_from_directory(FRONTEND_DIR, 'index.html')
    try:
        return send_from_directory(FRONTEND_DIR, path)
    except:
        return send_from_directory(FRONTEND_DIR, 'index.html')

@app.route('/encrypt', methods=['POST'])
def encrypt():
    data = request.json
    
    message = data.get('message', '')
    key = data.get('key', '')
    algorithm = data.get('algorithm', 'otp')
    key_type = data.get('key_type', '')  # For RSA: 'own_public', 'own_private', 'external_public'
    
    try:
        if algorithm == 'otp':
            result = otp_encrypt(message, key)
        elif algorithm == '3des':
            result = des3_encrypt(message, key)
        elif algorithm == 'aes':
            result = aes_encrypt(message, key)
        elif algorithm == 'rsa':
            if key_type == 'own_public':
                result = rsa_encrypt_with_own_public_key(message)
            elif key_type == 'own_private':
                result = rsa_encrypt_with_own_private_key(message)
            elif key_type == 'external_public':
                result = rsa_encrypt_with_external_key(message, key)
            else:
                return jsonify({'error': 'Invalid key type for RSA encryption'}), 400
        else:
            return jsonify({'error': 'Invalid algorithm'}), 400
            
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/decrypt', methods=['POST'])
def decrypt():
    data = request.json
    
    message = data.get('message', '')
    key = data.get('key', '')
    algorithm = data.get('algorithm', 'otp')
    key_type = data.get('key_type', '')  # For RSA: 'own_public', 'own_private', 'external_public'
    
    try:
        if algorithm == 'otp':
            result = otp_decrypt(message, key)
        elif algorithm == '3des':
            result = des3_decrypt(message, key)
        elif algorithm == 'aes':
            result = aes_decrypt(message, key)
        elif algorithm == 'rsa':
            if key_type == 'own_private':
                result = rsa_decrypt_with_own_private_key(message)
            elif key_type == 'own_public':
                result = rsa_decrypt_with_own_public_key(message)
            elif key_type == 'external_private':
                result = rsa_decrypt_with_external_key(message, key)
            else:
                return jsonify({'error': 'Invalid key type for RSA decryption'}), 400
        else:
            return jsonify({'error': 'Invalid algorithm'}), 400
            
        return jsonify({'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

if __name__ == '__main__':
    # SSL context setup
    ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    
    # Certificate paths - adjust if your keystore.p12 is in a different location
    keystore_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'keystore.p12')
    
    # If using the PKCS12 file directly, need to convert to PEM format first
    # Uncomment these if you want to run them each time, or run manually once
    """
    import subprocess
    cert_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert.pem')
    key_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'key.pem')
    
    # Check if certificate files exist, if not extract them from PKCS12
    if not (os.path.exists(cert_path) and os.path.exists(key_path)) and os.path.exists(keystore_path):
        # You'll need to provide your PKCS12 password when prompted
        subprocess.run(f'openssl pkcs12 -in {keystore_path} -clcerts -nokeys -out {cert_path}', shell=True)
        subprocess.run(f'openssl pkcs12 -in {keystore_path} -nocerts -nodes -out {key_path}', shell=True)
    """
    
    cert_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert.pem')
    key_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'key.pem')  # Note: matches your case from the command
    
    # Check if the certificate files exist
    if os.path.exists(cert_path) and os.path.exists(key_path):
        print(f"HTTPS Server running at https://localhost:5000")
        print(f"Frontend available at https://localhost:5000")
        app.run(debug=True, ssl_context=(cert_path, key_path), host='0.0.0.0', port=5000)
    else:
        print("SSL certificate files not found. Running in HTTP mode.")
        print(f"HTTP Server running at http://localhost:5000")
        print(f"Frontend available at http://localhost:5000")
        app.run(debug=True, host='0.0.0.0', port=5000) 