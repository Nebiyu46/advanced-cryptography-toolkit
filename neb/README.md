# Modern Encryption Application

This is a feature-rich encryption/decryption application that supports One-time Pad (OTP), 3DES, and AES algorithms. The application consists of a Flask backend and a modern vanilla JavaScript frontend with a responsive UI.

![Encryption App Screenshot](screenshot.png)

## Features

### Encryption/Decryption
- One-time Pad (OTP) encryption and decryption
- 3DES encryption and decryption
- AES encryption and decryption
- Real-time encryption/decryption as you type

### Modern UI
- Dark/Light theme toggle with persistent settings
- Toast notifications instead of alerts
- Character counters
- Key strength meter with visual feedback
- Random secure key generator
- Loading indicators for API operations
- Copy functionality for easy sharing
- Responsive design for all devices

## Prerequisites

- Python 3.6 or higher
- Flask 2.2.3 or higher
- PyCryptodome 3.10.1 or higher

## Installation and Running

### Setup

1. Navigate to the backend directory:
   ```
   cd backend
   ```

2. Create a virtual environment (optional but recommended):
   ```
   python -m venv venv
   ```

3. Activate the virtual environment:
   - On Windows:
     ```
     venv\Scripts\activate
     ```
   - On macOS/Linux:
     ```
     source venv/bin/activate
     ```

4. Install the required dependencies:
   ```
   pip install -r requirements.txt
   ```

5. Start the Flask server:
   ```
   python app.py
   ```

   The application will be available at `http://localhost:5000`.

The backend will now serve the frontend automatically, so you no longer need to run the frontend separately.

## Usage

1. Select the encryption algorithm from the dropdown menu.
2. Enter the message you want to encrypt in the "Message to Encrypt" text area.
3. Enter a key in the "Encryption Key" field or use the dice button to generate a random secure key.
4. The message will be encrypted automatically as you type, or you can click the "Encrypt" button.
5. The key strength meter will show how strong your encryption key is.
6. To decrypt, enter the encrypted message in the "Message to Decrypt" text area.
7. Enter the same key in the "Decryption Key" field.
8. The message will be decrypted automatically or you can click the "Decrypt" button.
9. Toggle between dark and light themes using the moon/sun icon in the top right.

## Notes

- The One-time Pad implementation requires a key that is at least as long as the message. If a shorter key is provided, it will be repeated or truncated as needed.
- For 3DES and AES, the provided key will be adjusted to meet the required key length specifications.
- All encrypted outputs are encoded in base64 to ensure safe transmission.
- The key strength meter analyzes length, character variety, and complexity to give feedback.

## Security Considerations

- This application is intended for educational purposes only.
- The implementation does not include all security features that would be necessary for a production-grade encryption system.
- Do not use this for encrypting sensitive data in a real-world scenario without proper security review.
- While the key generator creates strong keys, you should always follow best practices for key management. 