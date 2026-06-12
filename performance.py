# performance.py
import time
import os
try:
    import matplotlib.pyplot as plt
except ImportError:
    print("Warning: matplotlib not installed. Install with: pip install matplotlib")
    plt = None
from lfsr import LFSRStreamCipher
from aes import aes_encrypt, aes_decrypt

def generate_dummy_files():
    """Generates the test data files specified in the brief."""
    files = {"1_KB.dat": 1024, "100_KB.dat": 100 * 1024, "1_MB.dat": 1024 * 1024}
    print("Generating isolated test payload files...")
    for filename, size in files.items():
        with open(filename, "wb") as f:
            f.write(os.urandom(size))
    print("File preparation finished.\n")

def run_performance_test():
    file_targets = ["1_KB.dat", "100_KB.dat", "1_MB.dat"]
    raw_sizes = [1024, 100 * 1024, 1024 * 1024]
    sizes_labels = ["1 KB", "100 KB", "1 MB"]
    
    # Initialize cipher configurations
    lfsr_cipher = LFSRStreamCipher(seed=0b1011011001110011, taps=[16, 14, 13, 11])
    aes_key = b"A_Secure_16B_Key"
    
    # Storage arrays for table printing and graph plotting
    lfsr_enc_times, lfsr_dec_times = [], []
    aes_enc_times, aes_dec_times = [], []
    
    lfsr_enc_speeds, lfsr_dec_speeds = [], []
    aes_enc_speeds, aes_dec_speeds = [], []

    # Execute benchmarks across all targets
    for filename, bytes_size in zip(file_targets, raw_sizes):
        with open(filename, "rb") as f:
            raw_data = f.read()
            
        # --- LFSR BENCHMARK ---
        # Measure Encryption
        start_t = time.perf_counter()
        lfsr_encrypted = lfsr_cipher.process_data(raw_data)
        lfsr_enc = time.perf_counter() - start_t
        lfsr_enc_times.append(lfsr_enc)
        lfsr_enc_speeds.append((bytes_size / 1024) / lfsr_enc)  # KB/s
        
        # Measure Decryption
        start_t = time.perf_counter()
        lfsr_decrypted = lfsr_cipher.process_data(lfsr_encrypted)
        lfsr_dec = time.perf_counter() - start_t
        lfsr_dec_times.append(lfsr_dec)
        lfsr_dec_speeds.append((bytes_size / 1024) / lfsr_dec)  # KB/s
        
        assert raw_data == lfsr_decrypted
        
        # --- AES BENCHMARK ---
        # Measure Encryption
        start_t = time.perf_counter()
        aes_encrypted, iv = aes_encrypt(raw_data, aes_key)
        aes_enc = time.perf_counter() - start_t
        aes_enc_times.append(aes_enc)
        aes_enc_speeds.append((bytes_size / 1024) / aes_enc)  # KB/s
        
        # Measure Decryption
        start_t = time.perf_counter()
        aes_decrypt(aes_encrypted, aes_key, iv)
        aes_dec = time.perf_counter() - start_t
        aes_dec_times.append(aes_dec)
        aes_dec_speeds.append((bytes_size / 1024) / aes_dec)  # KB/s

    # ===================================================================
    # TABULATED RESULTS - TERMINAL DISPLAY TABLES
    # ===================================================================
    print("==================================================================================")
    print("LFSR Stream Cipher – Performance  Results")
    print("==================================================================================")
    print(f"{'File Size':<12}{'Encrypt (s)':<18}{'Decrypt (s)':<18}{'Enc Speed (KB/s)':<20}")
    print("----------------------------------------------------------------------------------")
    for size, enc, dec, spd in zip(sizes_labels, lfsr_enc_times, lfsr_dec_times, lfsr_enc_speeds):
        print(f"{size:<12}{enc:<18.6f}{dec:<18.6f}{spd:<20.2f}")
    print("==================================================================================\n")

    print("==================================================================================")
    print("AES Block Cipher – Performance Results")
    print("==================================================================================")
    print(f"{'File Size':<12}{'Encrypt (s)':<18}{'Decrypt (s)':<18}{'Enc Speed (KB/s)':<20}")
    print("----------------------------------------------------------------------------------")
    for size, enc, dec, spd in zip(sizes_labels, aes_enc_times, aes_dec_times, aes_enc_speeds):
        print(f"{size:<12}{enc:<18.6f}{dec:<18.6f}{spd:<20.2f}")
    print("==================================================================================\n")

    # ===================================================================
    # GRAPH GENERATION
    # ===================================================================
    x = range(len(sizes_labels))
    width = 0.30

    # --- GRAPH 1: ENCRYPTION PERFORMANCE ---
    plt.figure(figsize=(9, 5.5))
    plt.bar([i - width/2 for i in x], lfsr_enc_times, width, label='LFSR Encrypt', color='cornflowerblue')
    plt.bar([i + width/2 for i in x], aes_enc_times, width, label='AES Encrypt', color='lightcoral')
    
    plt.xlabel('File Size Parameters')
    plt.ylabel('Execution Time in Seconds (Log Scale)')
    plt.title('Encryption Performance Comparison: LFSR vs AES')
    plt.xticks(x, sizes_labels)
    plt.legend()
    plt.yscale('log')  
    plt.grid(True, which="both", ls="--", alpha=0.5)
    plt.tight_layout()
    plt.savefig("encryption_performance.png", dpi=300)
    plt.close()
    print("[Success] Encryption chart saved as 'encryption_performance.png'!")

    # --- GRAPH 2: DECRYPTION PERFORMANCE ---
    plt.figure(figsize=(9, 5.5))
    plt.bar([i - width/2 for i in x], lfsr_dec_times, width, label='LFSR Decrypt', color='royalblue')
    plt.bar([i + width/2 for i in x], aes_dec_times, width, label='AES Decrypt', color='crimson')
    
    plt.xlabel('File Size Parameters')
    plt.ylabel('Execution Time in Seconds (Log Scale)')
    plt.title('Decryption Performance Comparison: LFSR vs AES')
    plt.xticks(x, sizes_labels)
    plt.legend()
    plt.yscale('log')  
    plt.grid(True, which="both", ls="--", alpha=0.5)
    plt.tight_layout()
    plt.savefig("decryption_performance.png", dpi=300)
    plt.close()
    print("[Success] Decryption chart saved as 'decryption_performance.png'!")

    # Cleanup test files from directory
    for filename in file_targets:
        if os.path.exists(filename):
            os.remove(filename)

if __name__ == "__main__":
    generate_dummy_files()
    run_performance_test()