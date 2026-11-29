import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Reads and writes the encrypted vault file.
 * The file contains a format marker, salt, nonce, and encrypted data.
 */
public final class FileManager {
    private static final int FILE_MARKER = 0x50564155; // "PVAU"
    private static final int MAX_CIPHERTEXT_SIZE = 10_000_000;

    private FileManager() { }

    public static void write(Path path, byte[] salt, byte[] nonce, byte[] ciphertext)
            throws IOException {
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(path))) {
            out.writeInt(FILE_MARKER);
            out.writeInt(salt.length);
            out.write(salt);
            out.writeInt(nonce.length);
            out.write(nonce);
            out.writeInt(ciphertext.length);
            out.write(ciphertext);
        }
    }

    public static VaultFile read(Path path) throws IOException {
        try (DataInputStream in = new DataInputStream(Files.newInputStream(path))) {
            if (in.readInt() != FILE_MARKER) {
                throw new IOException("Unrecognized vault file format.");
            }

            int saltLength = in.readInt();
            if (saltLength != Encryption.SALT_LENGTH) {
                throw new IOException("Invalid vault salt.");
            }
            byte[] salt = in.readNBytes(saltLength);

            int nonceLength = in.readInt();
            if (nonceLength != Encryption.NONCE_LENGTH) {
                throw new IOException("Invalid vault nonce.");
            }
            byte[] nonce = in.readNBytes(nonceLength);

            int ciphertextLength = in.readInt();
            if (ciphertextLength < 16 || ciphertextLength > MAX_CIPHERTEXT_SIZE) {
                throw new IOException("Invalid encrypted data length.");
            }
            byte[] ciphertext = in.readNBytes(ciphertextLength);

            if (salt.length != saltLength || nonce.length != nonceLength
                    || ciphertext.length != ciphertextLength || in.read() != -1) {
                throw new IOException("Vault file is incomplete or contains unexpected data.");
            }

            return new VaultFile(salt, nonce, ciphertext);
        }
    }

    public static byte[] serializeRecords(java.util.List<PasswordRecord> records)
            throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeInt(records.size());
            for (PasswordRecord record : records) {
                out.writeUTF(record.getRecordName());
                out.writeUTF(record.getUsername());
                out.writeUTF(record.getPassword());
            }
        }
        return bytes.toByteArray();
    }

    public static java.util.List<PasswordRecord> deserializeRecords(byte[] data)
            throws IOException {
        java.util.List<PasswordRecord> records = new java.util.ArrayList<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            int count = in.readInt();
            if (count < 0 || count > 100_000) {
                throw new IOException("Invalid number of records.");
            }

            for (int i = 0; i < count; i++) {
                String name = in.readUTF();
                String username = in.readUTF();
                char[] password = in.readUTF().toCharArray();
                records.add(new PasswordRecord(name, username, password));
                java.util.Arrays.fill(password, '\0');
            }

            if (in.read() != -1) {
                throw new IOException("Unexpected data in vault.");
            }
        }
        return records;
    }

    public record VaultFile(byte[] salt, byte[] nonce, byte[] ciphertext) { }
}
