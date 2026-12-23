import hashlib
import hmac
import string


import pyotp
from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# Temporary storage. Values disappear when the application closes.
session = {
    "des": None,
    "aes": None,
    "rsa": None,
    "hybrid": None,
    "sha256": None,
    "hmac": None,
    "hotp_secret": None,
    "hotp_counter": 0,
    "totp_secret": None
}


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def print_result(label, value):
    print(f"\n{label}:")
    print(value)

# =========================================================
# 1. CAESAR CIPHER - MANUAL
# =========================================================

def caesar_encrypt(text, shift):
    result = ""
    shift = shift % 26

    for char in text:
        if char.isupper():
            result += chr((ord(char) - ord("A") + shift) % 26 + ord("A"))
        elif char.islower():
            result += chr((ord(char) - ord("a") + shift) % 26 + ord("a"))
        else:
            result += char

    return result


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


def caesar_encrypt_menu():
    text = input("Enter plaintext: ")

    while True:
        shift = input("Enter shift key: ")

        if shift.isdigit():
            shift = int(shift)
            break

        print("Please enter a valid number.")

    result = caesar_encrypt(text, shift)
    session["caesar"] = (result, shift)
    print_result("Ciphertext", result)


def caesar_decrypt_menu():
    text = input("Enter ciphertext: ")

    while True:
        shift = input("Enter shift key: ")

        if shift.isdigit():
            shift = int(shift)
            break

        print("Please enter a valid number.")

    print_result("Recovered plaintext", caesar_decrypt(text, shift))

# =========================================================
# 2. MONOALPHABETIC CIPHER - MANUAL
# Key must contain each English letter exactly once.
# =========================================================

ALPHABET = string.ascii_uppercase


def valid_substitution_key(key):
    key = key.upper()
    return len(key) == 26 and set(key) == set(ALPHABET)


def mono_encrypt(text, key):
    key = key.upper()
    result = ""

    for char in text:
        if char.isupper() and char in ALPHABET:
            result += key[ord(char) - ord("A")]
        elif char.islower() and char.upper() in ALPHABET:
            result += key[ord(char.upper()) - ord("A")].lower()
        else:
            result += char

    return result


def mono_decrypt(text, key):
    key = key.upper()
    result = ""
    reverse_key = {key[i]: ALPHABET[i] for i in range(26)}

    for char in text:
        if char.isupper() and char in reverse_key:
            result += reverse_key[char]
        elif char.islower() and char.upper() in reverse_key:
            result += reverse_key[char.upper()].lower()
        else:
            result += char

    return result


def mono_encrypt_menu():
    text = input("Enter plaintext: ")
    key = input("Enter 26-letter substitution key: ")
    if not valid_substitution_key(key):
        print("Invalid key. Use all 26 English letters exactly once.")
        return
    result = mono_encrypt(text, key)
    print_result("Ciphertext", result)


def mono_decrypt_menu():
    text = input("Enter ciphertext: ")
    key = input("Enter the same 26-letter substitution key: ")
    if not valid_substitution_key(key):
        print("Invalid key. Use all 26 English letters exactly once.")
        return
    print_result("Recovered plaintext", mono_decrypt(text, key))


# =========================================================
# 3. PLAYFAIR CIPHER - MANUAL
# I and J share one cell. X is used as a filler where needed.
# =========================================================

def playfair_matrix(key):
    key = key.upper().replace("J", "I")
    used = []
    for char in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if char.isalpha() and char not in used:
            used.append(char)
    return [used[i:i + 5] for i in range(0, 25, 5)]


def playfair_find(matrix, char):
    for row in range(5):
        for col in range(5):
            if matrix[row][col] == char:
                return row, col
    raise ValueError("Character is not in the Playfair matrix.")


def playfair_prepare(text):
    text = "".join(char for char in text.upper() if char.isalpha()).replace("J", "I")
    pairs = []
    i = 0

    while i < len(text):
        first = text[i]
        if i + 1 >= len(text):
            second = "X" if first != "X" else "Q"
            i += 1
        elif text[i] == text[i + 1]:
            second = "X" if first != "X" else "Q"
            i += 1
        else:
            second = text[i + 1]
            i += 2
        pairs.append(first + second)

    return pairs


def playfair_encrypt(text, key):
    matrix = playfair_matrix(key)
    pairs = playfair_prepare(text)
    result = ""

    for pair in pairs:
        r1, c1 = playfair_find(matrix, pair[0])
        r2, c2 = playfair_find(matrix, pair[1])

        if r1 == r2:
            result += matrix[r1][(c1 + 1) % 5]
            result += matrix[r2][(c2 + 1) % 5]
        elif c1 == c2:
            result += matrix[(r1 + 1) % 5][c1]
            result += matrix[(r2 + 1) % 5][c2]
        else:
            result += matrix[r1][c2]
            result += matrix[r2][c1]

    return result


def playfair_decrypt(text, key):
    matrix = playfair_matrix(key)
    text = "".join(char for char in text.upper() if char.isalpha()).replace("J", "I")

    if len(text) % 2 != 0:
        raise ValueError("Playfair ciphertext must contain an even number of letters.")

    result = ""

    for i in range(0, len(text), 2):
        first, second = text[i], text[i + 1]
        r1, c1 = playfair_find(matrix, first)
        r2, c2 = playfair_find(matrix, second)

        if r1 == r2:
            result += matrix[r1][(c1 - 1) % 5]
            result += matrix[r2][(c2 - 1) % 5]
        elif c1 == c2:
            result += matrix[(r1 - 1) % 5][c1]
            result += matrix[(r2 - 1) % 5][c2]
        else:
            result += matrix[r1][c2]
            result += matrix[r2][c1]

    return result


def playfair_encrypt_menu():
    while True:
        text = input("Enter plaintext: ")

        if text.isalpha():
            break

        print("Invalid input. Please enter letters only.")

    while True:
        key = input("Enter keyword: ")

        if key.isalpha():
            break

        print("Invalid input. Please enter letters only.")

    result = playfair_encrypt(text, key)
    print_result("Ciphertext", result)
    print("Note: J becomes I; filler X/Q may be added.")


def playfair_decrypt_menu():
    while True:
        text = input("Enter ciphertext: ")

        if text.isalpha():
            break

        print("Invalid input. Please enter letters only.")

    while True:
        key = input("Enter the same keyword: ")

        if key.isalpha():
            break

        print("Invalid input. Please enter letters only.")

    clean_text = "".join(char for char in text.upper() if char.isalpha())

    if len(clean_text) % 2 != 0:
        print("Error: Playfair ciphertext must contain an even number of letters.")
        return

    print_result("Recovered plaintext", playfair_decrypt(text, key))

# =========================================================
# 4. RAIL FENCE TRANSPOSITION CIPHER - MANUAL
# =========================================================

def rail_fence_encrypt(text, rails):
    if rails < 2:
        raise ValueError("Number of rails must be at least 2.")
    fence = [""] * rails
    row = 0
    direction = 1

    for char in text:
        fence[row] += char
        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1
        row += direction

    return "".join(fence)


def rail_fence_decrypt(ciphertext, rails):
    if rails < 2:
        raise ValueError("Number of rails must be at least 2.")

    pattern = []
    row = 0
    direction = 1

    for _ in ciphertext:
        pattern.append(row)
        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1
        row += direction

    counts = [pattern.count(r) for r in range(rails)]
    rail_chars = []
    position = 0

    for count in counts:
        rail_chars.append(list(ciphertext[position:position + count]))
        position += count

    indexes = [0] * rails
    result = ""

    for rail in pattern:
        result += rail_chars[rail][indexes[rail]]
        indexes[rail] += 1

    return result


def transposition_encrypt_menu():
    text = input("Enter plaintext: ")

    while True:
        rails = input("Enter number of rails (at least 2): ")

        if rails.isdigit() and int(rails) >= 2:
            rails = int(rails)
            break

        print("Please enter a number greater than or equal to 2.")

    print_result("Ciphertext", rail_fence_encrypt(text, rails))

def transposition_decrypt_menu():
    text = input("Enter ciphertext: ")

    while True:
        rails = input("Enter number of rails (at least 2): ")

        if rails.isdigit() and int(rails) >= 2:
            rails = int(rails)
            break

        print("Please enter a number greater than or equal to 2.")

    print_result("Recovered plaintext", rail_fence_decrypt(text, rails))


# =========================================================
# 5. DES - ESTABLISHED LIBRARY, CBC MODE
# DES is included for education only; it is obsolete.
# =========================================================

def des_encrypt_menu():
    plaintext = input("Enter plaintext: ").encode("utf-8")
    key = get_random_bytes(8)
    iv = get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, DES.block_size))

    session["des"] = (key, iv, ciphertext)
    print_result("Ciphertext (hex)", ciphertext.hex())
    print("A random DES key and IV were generated and saved temporarily.")
    print("This is a classroom demonstration, not secure modern encryption.")


def des_decrypt_menu():
    if session["des"] is None:
        print("Encrypt a message first in this session.")
        return

    key, iv, ciphertext = session["des"]
    try:
        cipher = DES.new(key, DES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext), DES.block_size)
        print_result("Recovered plaintext", plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        print("Decryption failed.")



# =========================================================
# 6. AES-128 - ESTABLISHED LIBRARY
# AES uses a 128-bit block and a 128-bit key.
# ECB mode is used for the classroom block demonstration.
# =========================================================

def aes_encrypt_menu():
    plaintext = input("Enter plaintext: ").encode("utf-8")

    key = get_random_bytes(16)  # AES-128 (128 bits)

    cipher = AES.new(key, AES.MODE_ECB)

    padded_plaintext = pad(plaintext, AES.block_size)
    ciphertext = cipher.encrypt(padded_plaintext)

    session["aes"] = (key, ciphertext)

    print_result("Ciphertext (hex)", ciphertext.hex())
    print_result("Key (hex)", key.hex())
    print("AES-128 encryption completed.")
    print("Block size: 128 bits (16 bytes).")
    print("Key size: 128 bits (16 bytes).")
    print("Number of blocks:", len(ciphertext) // AES.block_size)


def aes_decrypt_menu():
    if session["aes"] is None:
        print("Encrypt a message first in this session.")
        return

    key, ciphertext = session["aes"]

    try:
        cipher = AES.new(key, AES.MODE_ECB)
        decrypted = cipher.decrypt(ciphertext)
        plaintext = unpad(decrypted, AES.block_size)

        print_result("Recovered plaintext", plaintext.decode("utf-8"))

    except (ValueError, UnicodeDecodeError):
        print("AES-128 decryption failed.")

    print("\nFailure demonstrations:")

    # Wrong key demonstration
    wrong_key = get_random_bytes(16)

    try:
        wrong_cipher = AES.new(wrong_key, AES.MODE_ECB)
        wrong_decrypted = wrong_cipher.decrypt(ciphertext)
        wrong_plaintext = unpad(wrong_decrypted, AES.block_size)

        print("Wrong key: Padding passed, but the output is not trustworthy.")

    except ValueError:
        print("Wrong key: Padding check failed as expected.")

    # Modified ciphertext demonstration
    modified = bytearray(ciphertext)
    modified[0] ^= 1

    try:
        modified_cipher = AES.new(key, AES.MODE_ECB)
        modified_decrypted = modified_cipher.decrypt(bytes(modified))
        unpad(modified_decrypted, AES.block_size)

        print("Modified ciphertext: Padding passed, but data may be corrupted.")

    except ValueError:
        print("Modified ciphertext: Padding check failed.")

# =========================================================
# 7. RSA-OAEP - ESTABLISHED LIBRARY
# RSA-OAEP is for short messages / key wrapping, not large files.
# =========================================================

def rsa_encrypt_menu():
    plaintext = input("Enter a short plaintext message: ").encode("utf-8")
    key = RSA.generate(2048)
    public_key = key.publickey()
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)

    try:
        ciphertext = cipher.encrypt(plaintext)
        session["rsa"] = (key, ciphertext)
        print_result("Ciphertext (hex)", ciphertext.hex())
        print("A 2048-bit RSA key pair was generated and stored temporarily.")
    except ValueError as error:
        print("RSA encryption failed. The message may be too long.")
        print(error)


def rsa_decrypt_menu():
    if session["rsa"] is None:
        print("Encrypt a message first in this session.")
        return

    private_key, ciphertext = session["rsa"]

    try:
        plaintext = PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(ciphertext)
        print_result("Recovered plaintext", plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        print("RSA decryption failed.")

    print("\nWrong private-key demonstration:")
    wrong_key = RSA.generate(2048)
    try:
        PKCS1_OAEP.new(wrong_key, hashAlgo=SHA256).decrypt(ciphertext)
        print("Unexpected: wrong private-key test passed.")
    except ValueError:
        print("Wrong private-key test: FAILED as expected.")


# =========================================================
# 8. HYBRID ENCRYPTION - AES-GCM + RSA-OAEP
# =========================================================

def hybrid_encrypt_menu():
    plaintext = input("Enter plaintext: ").encode("utf-8")

    rsa_private = RSA.generate(2048)
    rsa_public = rsa_private.publickey()

    aes_key = get_random_bytes(16)
    aes_cipher = AES.new(aes_key, AES.MODE_GCM)
    ciphertext, tag = aes_cipher.encrypt_and_digest(plaintext)

    wrapped_key = PKCS1_OAEP.new(rsa_public, hashAlgo=SHA256).encrypt(aes_key)

    session["hybrid"] = (
        rsa_private, wrapped_key, aes_cipher.nonce, ciphertext, tag
    )

    print_result("AES ciphertext (hex)", ciphertext.hex())
    print_result("RSA-protected AES key (hex)", wrapped_key.hex())
    print("The AES key is protected by the RSA public key.")
    print("The private key and encrypted data are stored temporarily.")


def hybrid_decrypt_menu():
    if session["hybrid"] is None:
        print("Encrypt a message first in this session.")
        return

    private_key, wrapped_key, nonce, ciphertext, tag = session["hybrid"]

    try:
        aes_key = PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(wrapped_key)
        plaintext = AES.new(aes_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(
            ciphertext, tag
        )
        print_result("Recovered plaintext", plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        print("Hybrid decryption failed.")

    print("\nWrong private-key demonstration:")
    wrong_private = RSA.generate(2048)
    try:
        PKCS1_OAEP.new(wrong_private, hashAlgo=SHA256).decrypt(wrapped_key)
        print("Unexpected: wrong private-key test passed.")
    except ValueError:
        print("Wrong private-key test: FAILED as expected.")


# =========================================================
# 9. SHA-256 HASHING
# =========================================================

def sha_generate_menu():
    message = input("Enter message: ")
    digest = hashlib.sha256(message.encode("utf-8")).hexdigest()
    session["sha256"] = (message, digest)

    print_result("SHA-256 digest", digest)

    changed_message = message + " "
    changed_digest = hashlib.sha256(changed_message.encode("utf-8")).hexdigest()
    print("\nSmall-change demonstration:")
    print("Original and changed messages have different digests:",
          digest != changed_digest)


def sha_verify_menu():
    message = input("Enter message: ")
    expected = input("Enter expected SHA-256 digest: ").strip().lower()
    actual = hashlib.sha256(message.encode("utf-8")).hexdigest()

    if hmac.compare_digest(actual, expected):
        print("Hash verification: MATCH.")
    else:
        print("Hash verification: NO MATCH.")


# =========================================================
# 10. HMAC AUTHENTICATION
# =========================================================

def hmac_generate_menu():
    message = input("Enter message: ").encode("utf-8")
    key = get_random_bytes(32)
    mac = hmac.new(key, message, hashlib.sha256).hexdigest()
    session["hmac"] = (key, message, mac)

    print_result("HMAC-SHA256", mac)
    print("A random secret key is stored temporarily; it is not displayed.")

    changed_message = message + b"!"
    changed_mac = hmac.new(key, changed_message, hashlib.sha256).hexdigest()
    print("Verification after changing message:",
          hmac.compare_digest(mac, changed_mac))

    wrong_key = get_random_bytes(32)
    wrong_key_mac = hmac.new(wrong_key, message, hashlib.sha256).hexdigest()
    print("Verification using a different key:",
          hmac.compare_digest(mac, wrong_key_mac))


def hmac_verify_menu():
    if session["hmac"] is None:
        print("Generate an HMAC first in this session.")
        return

    key, original_message, expected_mac = session["hmac"]
    message = input("Enter message to verify: ").encode("utf-8")
    supplied_mac = input("Enter HMAC value: ").strip().lower()
    actual_mac = hmac.new(key, message, hashlib.sha256).hexdigest()

    if hmac.compare_digest(actual_mac, supplied_mac):
        print("HMAC verification: VALID.")
    else:
        print("HMAC verification: INVALID.")


# =========================================================
# 11. HOTP AND TOTP - ESTABLISHED LIBRARY (PyOTP)
# =========================================================

def otp_generate_menu():
    print("\n1. Generate HOTP")
    print("2. Generate TOTP")
    choice = input("Choose OTP type: ")

    if choice == "1":
        secret = pyotp.random_base32()
        counter = 0
        otp = pyotp.HOTP(secret)
        code = otp.at(counter)

        session["hotp_secret"] = secret
        session["hotp_counter"] = counter

        print_result("HOTP code", code)
        print("Counter:", counter)
        print("Secret is stored temporarily for this demonstration.")

    elif choice == "2":
        secret = pyotp.random_base32()
        otp = pyotp.TOTP(secret)
        code = otp.now()

        session["totp_secret"] = secret

        print_result("TOTP code", code)
        print("Time step: 30 seconds.")
        print("Secret is stored temporarily for this demonstration.")

    else:
        print("Invalid OTP type.")


def otp_verify_menu():
    print("\n1. Verify HOTP")
    print("2. Verify TOTP")
    choice = input("Choose OTP type: ")
    code = input("Enter the OTP code: ").strip()

    if choice == "1":
        if session["hotp_secret"] is None:
            print("Generate an HOTP first.")
            return

        otp = pyotp.HOTP(session["hotp_secret"])
        counter = session["hotp_counter"]

        if otp.verify(code, counter=counter):
            print("HOTP verification: VALID.")
            session["hotp_counter"] += 1
        else:
            print("HOTP verification: INVALID.")

    elif choice == "2":
        if session["totp_secret"] is None:
            print("Generate a TOTP first.")
            return

        otp = pyotp.TOTP(session["totp_secret"])
        if otp.verify(code, valid_window=1):
            print("TOTP verification: VALID.")
        else:
            print("TOTP verification: INVALID or EXPIRED.")
    else:
        print("Invalid OTP type.")


# =========================================================
# MENU SYSTEM - SAME STRUCTURE AS YOUR ORIGINAL MENU
# The two action functions are added so menu choices do work.
# =========================================================

def operation_menu(title, first_option, second_option, first_action, second_action):
    while True:
        print("\n========================================")
        print(f"          {title.upper()}")
        print("========================================")
        print(f"1. {first_option}")
        print(f"2. {second_option}")
        print("0. Back to Main Menu")
        print("========================================")

        choice = input("Choose an option: ")

        if choice == "1":
            first_action()

        elif choice == "2":
            second_action()

        elif choice == "0":
            break

        else:
            print("Invalid option. Please try again.")


def classical_menu():
    while True:
        print("\n========================================")
        print("          CLASSICAL CIPHERS")
        print("========================================")
        print("1. Caesar Cipher")
        print("2. Monoalphabetic Cipher")
        print("3. Playfair Cipher")
        print("4. Transposition Cipher")
        print("0. Back to Main Menu")
        print("========================================")

        choice = input("Choose a cipher: ")

        if choice == "1":
            operation_menu("Caesar Cipher", "Encrypt", "Decrypt",
                           caesar_encrypt_menu, caesar_decrypt_menu)

        elif choice == "2":
            operation_menu("Monoalphabetic Cipher", "Encrypt", "Decrypt",
                           mono_encrypt_menu, mono_decrypt_menu)

        elif choice == "3":
            operation_menu("Playfair Cipher", "Encrypt", "Decrypt",
                           playfair_encrypt_menu, playfair_decrypt_menu)

        elif choice == "4":
            operation_menu("Transposition Cipher", "Encrypt", "Decrypt",
                           transposition_encrypt_menu, transposition_decrypt_menu)

        elif choice == "0":
            break

        else:
            print("Invalid option. Please try again.")


def display_menu():
    print("\n========================================")
    print("   CRYPTOGRAPHIC DEMONSTRATION SYSTEM")
    print("========================================")
    print("1. Classical Ciphers")
    print("2. DES Encryption")
    print("3. AES Encryption")
    print("4. RSA Encryption")
    print("5. Hybrid Encryption")
    print("6. SHA-256 Hashing")
    print("7. HMAC Authentication")
    print("8. One-Time Password (OTP)")
    print("0. Exit")
    print("========================================")


def main():
    while True:
        display_menu()

        choice = input("Choose an option: ")

        if choice == "1":
            classical_menu()

        elif choice == "2":
            operation_menu("DES Encryption", "Encrypt", "Decrypt",
                           des_encrypt_menu, des_decrypt_menu)

        elif choice == "3":
            operation_menu("AES Encryption", "Encrypt", "Decrypt",
                           aes_encrypt_menu, aes_decrypt_menu)

        elif choice == "4":
            operation_menu("RSA Encryption", "Encrypt", "Decrypt",
                           rsa_encrypt_menu, rsa_decrypt_menu)

        elif choice == "5":
            operation_menu("Hybrid Encryption", "Encrypt", "Decrypt",
                           hybrid_encrypt_menu, hybrid_decrypt_menu)

        elif choice == "6":
            operation_menu("SHA-256 Hashing", "Generate Hash", "Verify Hash",
                           sha_generate_menu, sha_verify_menu)

        elif choice == "7":
            operation_menu("HMAC Authentication", "Generate MAC", "Verify MAC",
                           hmac_generate_menu, hmac_verify_menu)

        elif choice == "8":
            operation_menu("One-Time Password (OTP)", "Generate OTP", "Verify OTP",
                           otp_generate_menu, otp_verify_menu)

        elif choice == "0":
            print("Exiting application. Goodbye!")
            break

        else:
            print("Invalid option. Please try again.")


main()
