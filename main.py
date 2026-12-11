
def operation_menu(title, first_option, second_option):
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
            print(f"{first_option} selected.")

        elif choice == "2":
            print(f"{second_option} selected.")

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
            operation_menu("Caesar Cipher", "Encrypt", "Decrypt")

        elif choice == "2":
            operation_menu("Monoalphabetic Cipher", "Encrypt", "Decrypt")

        elif choice == "3":
            operation_menu("Playfair Cipher", "Encrypt", "Decrypt")

        elif choice == "4":
            operation_menu("Transposition Cipher", "Encrypt", "Decrypt")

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
            operation_menu("DES Encryption", "Encrypt", "Decrypt")

        elif choice == "3":
            operation_menu("AES Encryption", "Encrypt", "Decrypt")

        elif choice == "4":
            operation_menu("RSA Encryption", "Encrypt", "Decrypt")

        elif choice == "5":
            operation_menu("Hybrid Encryption", "Encrypt", "Decrypt")

        elif choice == "6":
            operation_menu("SHA-256 Hashing", "Generate Hash", "Verify Hash")

        elif choice == "7":
            operation_menu("HMAC Authentication", "Generate MAC", "Verify MAC")

        elif choice == "8":
            operation_menu("One-Time Password (OTP)", "Generate OTP", "Verify OTP")

        elif choice == "0":
            print("Exiting application. Goodbye!")
            break

        else:
            print("Invalid option. Please try again.")


main()
