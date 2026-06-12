# aes.py
##AES Block Cipher Implementation (Strict Output Layout Alignment##

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os

def aes_encrypt(plaintext: bytes, key: bytes) -> tuple:
    """
    Encrypts data using AES-CBC mode.
    """
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(plaintext, AES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    return ciphertext, iv

def aes_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypts AES-CBC encrypted data and strips away the padding.
    """
    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_padded = cipher.decrypt(ciphertext)
    plaintext = unpad(decrypted_padded, AES.block_size)
    return plaintext

    
if __name__ == "__main__":
    print("\n------------- Interactive AES Block Cipher -------------")
    
    # Secret Key Parameters
    correct_secret_key = b"ThisIsA16ByteKey" 
    expected_key = "Sir Akmal Is Amazing"
    
    # 1. User Input for Plaintext
    user_input = input("\nEnter the plaintext you want to encrypt: ")
    message = user_input.encode('utf-8')
    print("\n--------------------------------------------------------")
    
    # Encrypt
    encrypted_msg, crypto_iv = aes_encrypt(message, correct_secret_key)
    
    print("\nEncryption Phase Complete.")
    print(f"Generated Ciphertext (Hex): {encrypted_msg.hex()}")
    
    print("\n--------------------------------------------------------")
    
    # 2. User Input for Decryption Key (Sir Akmal Is Amazing)
    print("\n\n------------------ Decryption Phase --------------------")
    entered_key = input("\nEnter the decryption key: ")
    print("\n--------------------------------------------------------")
    
    # 3. Verify Key and Display 
    if entered_key == expected_key:
        #  Key match status must match with (Sir Akmal Is Amazing)
        print("Key Status            : Key Match Successful! Decrypting...")
        
        decrypted_msg = aes_decrypt(encrypted_msg, correct_secret_key, crypto_iv)
        
        #  Decrypted Plaintext
        print(f"Decrypted Plaintext   : {decrypted_msg.decode('utf-8')}")
        
        # Check if the Ciphertext matched the original
        print(f"Matched Ciphertext    : {encrypted_msg.hex()}")
        
        print("Verification          : AES Execution Successful!")
        
    else:
        # If the Key are not match with (Sir Akmal Is Amazing)
        print("Key Status            : Key Mismatch! Simulating decryption failure...")
        
        # Handling the block corruption safely
        wrong_secret_key = b"Wrong16ByteKey__"
        try:
            decrypted_msg = aes_decrypt(encrypted_msg, wrong_secret_key, crypto_iv)
            garbage_output = decrypted_msg.decode('utf-8', errors='replace')
        except (ValueError, SyntaxError):
            cipher = AES.new(wrong_secret_key, AES.MODE_CBC, crypto_iv)
            garbage_output = cipher.decrypt(encrypted_msg).hex()
            
        # Decrypted Plaintext (Garbage block output due to wrong key)
        print(f"Garbage Output        : {garbage_output}")
        
        #  If the Ciphertext are not matched
        print(f"Attempted Ciphertext  : {encrypted_msg.hex()}")
        
        print("Verification          : Decryption failed. Access denied.")

    print("--------------------------------------------------------\n")