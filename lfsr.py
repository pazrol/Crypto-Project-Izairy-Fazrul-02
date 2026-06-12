# lfsr.py
#LFSR Stream Cipher Implementation#

class LFSRStreamCipher:
    def __init__(self, seed: int, taps: list):
        if seed == 0:
            raise ValueError("Seed cannot be zero for an LFSR.")
        self.initial_seed = seed
        self.taps = taps
        self.max_tap = max(taps)
        self.mask = (1 << self.max_tap) - 1
        self.state = seed

    def reset(self):
        self.state = self.initial_seed

    def _shift(self) -> int:
        feedback = 0
        for tap in self.taps:
            feedback ^= (self.state >> (tap - 1)) & 1
        
        # Shift state right by 1, and prepend the feedback bit at the MSB position
        self.state = ((self.state >> 1) | (feedback << (self.max_tap - 1))) & self.mask
        return self.state & 1

    def generate_keystream_byte(self) -> int:
        byte = 0
        for _ in range(8):
            byte = (byte << 1) | self._shift()
        return byte

    def process_data(self, data: bytes) -> bytes:
        self.reset()  
        output = bytearray()
        for byte in data:
            keystream_byte = self.generate_keystream_byte()
            output.append(byte ^ keystream_byte)  
        return bytes(output)

#To Runnnnnnn
if __name__ == "__main__":
    print("\n----------- Interactive LFSR Stream Cipher -----------")
    
    # Secret Key Parameters 
    correct_seed = 0b1101011011011101 
    feedback_taps = [16, 14, 13, 11] # Mathematical polynomial taps
    expected_key = "AmazingUPTM"
    
    # 1. User inputs plaintext for encryption
    user_input = input("\nEnter the plaintext you want to encrypt: ")
    secret_message = user_input.encode('utf-8')
    print("\n------------------------------------------------------")
    
    # Encrypt the message
    encrypt_cipher = LFSRStreamCipher(seed=correct_seed, taps=feedback_taps)
    ciphertext = encrypt_cipher.process_data(secret_message)
    
    print("\nEncryption Successful!")
    print(f"Generated Ciphertext (Hex)      : {ciphertext.hex()}")
    
    print("\n------------------------------------------------------")
    
    # 2. User inputs key(AmazingUPTM) for decryption
    print("\n----------------- Decryption Phase -------------------")
    entered_key = input("\nEnter the decryption key: ")
    print("\n------------------------------------------------------")
    
    # 3. Verify key and decrypt 
    if entered_key == expected_key:
        # Key status must match with (AmazingUPTM)
        print("Key Status            : Key Match Successful! Decrypting...") 
        
        decrypt_cipher = LFSRStreamCipher(seed=correct_seed, taps=feedback_taps)
        decrypted_message = decrypt_cipher.process_data(ciphertext)
        
        # Decrypted plaintext
        print(f"Decrypted Plaintext   : {decrypted_message.decode('utf-8')}")
        
        # show the Ciphertext are matched or not
        print(f"Matched Ciphertext    : {ciphertext.hex()}")
        
        # Verification check
        assert secret_message == decrypted_message, "Decryption failed to match original text!"
        print("Verification          : Successful decryption verified!")
        
    else:
        # Key status must match with (AmazingUPTM)
        print("Key Status            : Key Mismatch! Simulating decryption failure...") 
        
        # Use an incorrect seed to demonstrate what happens with the wrong key
        wrong_seed = 0b1111000011110000 
        decrypt_cipher = LFSRStreamCipher(seed=wrong_seed, taps=feedback_taps)
        decrypted_message = decrypt_cipher.process_data(ciphertext)
        
        # Decrypted "plaintext" (garbage output)
        print(f"Garbage Output (Hex)  : {decrypted_message.hex()}")
        
        # If the Ciphertext are not matched 
        print(f"Attempted Ciphertext  : {ciphertext.hex()}")
        
        print("Verification          : Decryption failed. Access denied.")
        
    print("------------------------------------------------------\n")