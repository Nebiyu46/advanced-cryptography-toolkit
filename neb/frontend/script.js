document.addEventListener('DOMContentLoaded', function() {
    // Get elements
    const algorithmSelect = document.getElementById('algorithm');
    const encryptInput = document.getElementById('encrypt-input');
    const encryptionKey = document.getElementById('encryption-key');
    const encryptBtn = document.getElementById('encrypt-btn');
    const encryptResult = document.getElementById('encrypt-result');
    const copyEncryptionBtn = document.getElementById('copy-encryption-btn');
    
    const decryptInput = document.getElementById('decrypt-input');
    const decryptionKey = document.getElementById('decryption-key');
    const decryptBtn = document.getElementById('decrypt-btn');
    const decryptResult = document.getElementById('decrypt-result');
    const copyDecryptionBtn = document.getElementById('copy-decryption-btn');
    
    // RSA Key Type elements
    const encryptionKeyTypeContainer = document.getElementById('encryption-key-type-container');
    const encryptionKeyType = document.getElementById('encryption-key-type');
    const decryptionKeyTypeContainer = document.getElementById('decryption-key-type-container');
    const decryptionKeyType = document.getElementById('decryption-key-type');
    
    const notificationContainer = document.getElementById('notification-container');
    
    // Backend URL (use relative path when served from the same origin)
    // This will work for both HTTP and HTTPS
    const backendUrl = '';
    
    // Show HTTPS notification if using secure connection
    if (window.location.protocol === 'https:') {
        showNotification('Secure encrypted connection established!', 'success', 5000);
    }
    
    // Timer variables for debouncing
    let encryptTimer;
    let decryptTimer;
    
    // Notification function
    function showNotification(message, type = 'info', duration = 3000) {
        const notification = document.createElement('div');
        notification.className = `notification ${type}`;
        notification.textContent = message;
        
        notificationContainer.appendChild(notification);
        
        // Remove after duration
        setTimeout(() => {
            notification.classList.add('fade-out');
            setTimeout(() => {
                notification.remove();
            }, 1000);
        }, duration);
    }
    
    // Function to toggle RSA key elements based on algorithm selection
    function toggleRsaKeyElements() {
        const isRsa = algorithmSelect.value === 'rsa';
        
        // Toggle visibility of key type selectors
        encryptionKeyTypeContainer.style.display = isRsa ? 'block' : 'none';
        decryptionKeyTypeContainer.style.display = isRsa ? 'block' : 'none';
        
        // Toggle key input field visibility based on RSA key type
        updateKeyFieldState();
    }
    
    // Function to update key field state based on RSA key type selection
    function updateKeyFieldState() {
        const isRsa = algorithmSelect.value === 'rsa';
        
        if (isRsa) {
            // Handle encryption key field
            if (encryptionKeyType.value === 'own_public' || encryptionKeyType.value === 'own_private') {
                encryptionKey.style.display = 'none';
                document.querySelector('.encrypt-section .key-container label').textContent = 
                    encryptionKeyType.value === 'own_public' ? 'Using Own Public Key:' : 'Using Own Private Key:';
            } else if (encryptionKeyType.value === 'external_public') {
                encryptionKey.style.display = 'block';
                encryptionKey.style.height = '80px'; // Make it larger for RSA keys
                document.querySelector('.encrypt-section .key-container label').textContent = 'External Public Key:';
            }
            
            // Handle decryption key field
            if (decryptionKeyType.value === 'own_private' || decryptionKeyType.value === 'own_public') {
                decryptionKey.style.display = 'none';
                document.querySelector('.decrypt-section .key-container label').textContent = 
                    decryptionKeyType.value === 'own_private' ? 'Using Own Private Key:' : 'Using Own Public Key:';
            } else if (decryptionKeyType.value === 'external_private') {
                decryptionKey.style.display = 'block';
                decryptionKey.style.height = '80px'; // Make it larger for RSA keys
                document.querySelector('.decrypt-section .key-container label').textContent = 'External Private Key:';
            }
        } else {
            // Reset to default states for non-RSA algorithms
            encryptionKey.style.display = 'block';
            encryptionKey.style.height = ''; // Reset to default height
            decryptionKey.style.display = 'block';
            decryptionKey.style.height = ''; // Reset to default height
            document.querySelector('.encrypt-section .key-container label').textContent = 'Encryption Key:';
            document.querySelector('.decrypt-section .key-container label').textContent = 'Decryption Key:';
        }
    }
    
    // Encrypt function
    async function encrypt(showNotification = true) {
        const message = encryptInput.value;
        const algorithm = algorithmSelect.value;
        
        if (!message) {
            if (showNotification) showNotification('Please enter a message to encrypt', 'error');
            return;
        }
        
        // Handle different algorithms
        const requestData = {
            message,
            algorithm
        };
        
        // For RSA, add key_type and handle key appropriately
        if (algorithm === 'rsa') {
            requestData.key_type = encryptionKeyType.value;
            
            if (encryptionKeyType.value === 'external_public') {
                const key = encryptionKey.value;
                if (!key) {
                    if (showNotification) showNotification('Please enter an external public key', 'error');
                    return;
                }
                requestData.key = key;
            }
        } else {
            // For non-RSA algorithms
            const key = encryptionKey.value;
            if (!key) {
                if (showNotification) showNotification('Please enter an encryption key', 'error');
                return;
            }
            requestData.key = key;
        }
        
        try {
            const response = await fetch(`${backendUrl}/encrypt`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(requestData)
            });
            
            const data = await response.json();
            
            if (!response.ok) {
                if (showNotification) showNotification(`Error (${response.status}): ${data.error || 'Unknown error'}`, 'error');
                return;
            }
            
            if (data.error) {
                if (showNotification) showNotification(`Error: ${data.error}`, 'error');
                return;
            }
            
            encryptResult.value = data.result;
            if (showNotification) showNotification('Message encrypted!', 'success');
        } catch (error) {
            if (showNotification) showNotification(`Error: ${error.message}. Check if server is running.`, 'error');
        }
    }
    
    // Decrypt function
    async function decrypt(showNotification = true) {
        const message = decryptInput.value;
        const algorithm = algorithmSelect.value;
        
        if (!message) {
            if (showNotification) showNotification('Please enter a message to decrypt', 'error');
            return;
        }
        
        // Handle different algorithms
        const requestData = {
            message,
            algorithm
        };
        
        // For RSA, add key_type and handle key appropriately
        if (algorithm === 'rsa') {
            requestData.key_type = decryptionKeyType.value;
            
            if (decryptionKeyType.value === 'external_private') {
                const key = decryptionKey.value;
                if (!key) {
                    if (showNotification) showNotification('Please enter an external private key', 'error');
                    return;
                }
                requestData.key = key;
            }
        } else {
            // For non-RSA algorithms
            const key = decryptionKey.value;
            if (!key) {
                if (showNotification) showNotification('Please enter a decryption key', 'error');
                return;
            }
            requestData.key = key;
        }
        
        try {
            const response = await fetch(`${backendUrl}/decrypt`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify(requestData)
            });
            
            const data = await response.json();
            
            if (!response.ok) {
                if (showNotification) showNotification(`Error (${response.status}): ${data.error || 'Unknown error'}`, 'error');
                return;
            }
            
            if (data.error) {
                if (showNotification) showNotification(`Error: ${data.error}`, 'error');
                return;
            }
            
            // If we're decrypting with public key what was encrypted with private key,
            // we need to do a second decryption step with the private key
            if (algorithm === 'rsa' && decryptionKeyType.value === 'own_public') {
                // The result is actually the extracted encrypted data that needs to be decrypted with private key
                const extractedData = data.result;
                
                // Now decrypt this data with private key
                const secondRequestData = {
                    message: extractedData,
                    algorithm: 'rsa',
                    key_type: 'own_private'
                };
                
                try {
                    const secondResponse = await fetch(`${backendUrl}/decrypt`, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json'
                        },
                        body: JSON.stringify(secondRequestData)
                    });
                    
                    const secondData = await secondResponse.json();
                    
                    if (!secondResponse.ok || secondData.error) {
                        if (showNotification) showNotification(`Error in second step: ${secondData.error || 'Unknown error'}`, 'error');
                        return;
                    }
                    
                    decryptResult.value = secondData.result;
                    if (showNotification) showNotification('Message verified and decrypted!', 'success');
                } catch (error) {
                    if (showNotification) showNotification(`Error in second step: ${error.message}`, 'error');
                }
            } else {
                // Normal case - just display the result
                decryptResult.value = data.result;
                if (showNotification) showNotification('Message decrypted!', 'success');
            }
        } catch (error) {
            if (showNotification) showNotification(`Error: ${error.message}. Check if server is running.`, 'error');
        }
    }
    
    // Copy functions
    function copyEncryptedText() {
        encryptResult.select();
        document.execCommand('copy');
        showNotification('Encrypted text copied to clipboard!', 'success');
    }
    
    function copyDecryptedText() {
        decryptResult.select();
        document.execCommand('copy');
        showNotification('Decrypted text copied to clipboard!', 'success');
    }
    
    // Real-time encryption/decryption with debouncing
    function debounceEncrypt() {
        clearTimeout(encryptTimer);
        encryptTimer = setTimeout(() => {
            if (encryptInput.value && (encryptionKey.value || algorithmSelect.value === 'rsa')) {
                encrypt(false);
            }
        }, 500); // 500ms delay
    }
    
    function debounceDecrypt() {
        clearTimeout(decryptTimer);
        decryptTimer = setTimeout(() => {
            if (decryptInput.value && (decryptionKey.value || algorithmSelect.value === 'rsa')) {
                decrypt(false);
            }
        }, 500); // 500ms delay
    }
    
    // Event listeners for algorithm change
    algorithmSelect.addEventListener('change', toggleRsaKeyElements);
    
    // Event listeners for RSA key type selection
    encryptionKeyType.addEventListener('change', updateKeyFieldState);
    decryptionKeyType.addEventListener('change', updateKeyFieldState);
    
    // Event listeners for real-time encryption/decryption
    encryptInput.addEventListener('input', debounceEncrypt);
    encryptionKey.addEventListener('input', debounceEncrypt);
    decryptInput.addEventListener('input', debounceDecrypt);
    decryptionKey.addEventListener('input', debounceDecrypt);
    
    // Algorithm change also triggers encryption/decryption
    algorithmSelect.addEventListener('change', () => {
        if (encryptInput.value) debounceEncrypt();
        if (decryptInput.value) debounceDecrypt();
    });
    
    // Button event listeners (still useful for explicit triggering)
    encryptBtn.addEventListener('click', () => encrypt(true));
    decryptBtn.addEventListener('click', () => decrypt(true));
    copyEncryptionBtn.addEventListener('click', copyEncryptedText);
    copyDecryptionBtn.addEventListener('click', copyDecryptedText);
    
    // Sync keys between encryption and decryption (only for non-RSA)
    encryptionKey.addEventListener('input', () => {
        if (algorithmSelect.value !== 'rsa') {
            decryptionKey.value = encryptionKey.value;
            debounceDecrypt();
        }
    });
    
    decryptionKey.addEventListener('input', () => {
        if (algorithmSelect.value !== 'rsa') {
            encryptionKey.value = decryptionKey.value;
            debounceEncrypt();
        }
    });
    
    // Allow copying result to input fields for testing
    encryptResult.addEventListener('click', function() {
        decryptInput.value = this.value;
        debounceDecrypt();
    });
    
    decryptResult.addEventListener('click', function() {
        encryptInput.value = this.value;
        debounceEncrypt();
    });
    
    // Initialize RSA elements on page load
    toggleRsaKeyElements();
}); 