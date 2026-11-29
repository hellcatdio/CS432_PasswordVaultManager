# Password Vault

A command-line password manager built with **Java** for a CS 432 course project. The application lets a user create a password vault, sign in with a master password, save website or application credentials, and retrieve saved credentials.

> **Course project / educational use:** This project demonstrates basic password-vault functionality and Java cryptography. It is not intended to protect real-world or sensitive passwords. Use sample credentials while developing and testing.

## Features

- Create a vault with a vault name and master password
- Sign in to an existing vault
- Add credential records containing a website/application name, username, and password
- Search for and retrieve saved credential records
- View the names of saved records
- Encrypt vault contents before writing them to disk

## Technology and security

- **Language:** Java (Java 17 or newer)
- **Interface:** Command-line
- **Key derivation:** PBKDF2 with HMAC-SHA-256
- **Encryption:** AES-256-GCM
- **Storage:** Local encrypted `.vault` files

The application generates a random salt for each vault and derives an AES key from the master password using PBKDF2. It generates a fresh 12-byte nonce for each save operation and uses AES-GCM to encrypt and authenticate the vault data. The salt, nonce, and ciphertext are stored in the vault file; the master password itself is not written to the file.

## Project structure

```text
PasswordVault/
├── PasswordVault.java   # Main menu and command-line interaction
├── Vault.java           # Vault creation, sign-in, and record management
├── PasswordRecord.java  # Represents a saved credential
├── Encryption.java      # Key derivation and AES-GCM operations
├── FileManager.java     # Reads and writes encrypted vault files
├── README.md
└── .gitignore
```

## Requirements

- Java Development Kit (JDK) 17 or newer
- A terminal or Java-compatible IDE, such as Visual Studio Code

Check your Java installation:

```bash
java -version
javac -version
```

## Compile and run

1. Clone the repository:

   ```bash
   git clone <YOUR-REPOSITORY-URL>
   ```

2. Change into the project directory:

   ```bash
   cd PasswordVault
   ```

3. Compile the Java source files:

   ```bash
   javac *.java
   ```

4. Run the application:

   ```bash
   java PasswordVault
   ```

The application creates a `vaults/` directory in the current working directory. Each vault is stored as a `.vault` file in that directory.

## How to use

When the application starts, the main menu offers these options:

1. **Create New Vault** — enter a vault name and choose a master password.
2. **Sign In** — enter the existing vault name and its master password.
3. **Exit** — close the application.

After signing in, the vault menu allows you to:

1. Add a password record.
2. Retrieve a record by website/application name.
3. View the names of saved records.
4. Sign out.

## Source file responsibilities

| File | Responsibility |
|---|---|
| `PasswordVault.java` | Displays menus, reads user input, and coordinates the application |
| `Vault.java` | Creates and opens vaults, manages records, and saves changes |
| `PasswordRecord.java` | Represents a website/application name, username, and password |
| `Encryption.java` | Generates salts/nonces, derives keys with PBKDF2, and encrypts/decrypts with AES-GCM |
| `FileManager.java` | Serializes records and reads/writes the encrypted vault file |

## Security and limitations

This is a learning project, not a production password manager. In particular:

- Do not use real, reused, or important passwords when testing.
- Keep vault files and backups private.
- Do not commit generated vault files to GitHub. The included `.gitignore` excludes the `vaults/` directory.
- Password masking depends on the terminal. Some IDE consoles may display characters while a password is typed.
- The current version is a basic implementation and does not include features such as password editing/deletion, password generation, automatic locking, multi-user support, or a password recovery process.
- Java cannot guarantee that sensitive values are completely erased from memory.

## Team

CS 432 Password Manager/Vault project.

Add project contributors and course details here if desired.

## License

No license has been added. If you intend to let others reuse or distribute this project, choose and add an appropriate license.
