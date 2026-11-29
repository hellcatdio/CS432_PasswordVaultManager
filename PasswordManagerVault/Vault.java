import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * An unlocked vault. Records are kept in memory only while the vault is open.
 */
public class Vault implements AutoCloseable {
    private final Path filePath;
    private final byte[] salt;
    private final SecretKey key;
    private final List<PasswordRecord> records;

    private Vault(Path filePath, byte[] salt, SecretKey key,
                  List<PasswordRecord> records) {
        this.filePath = filePath;
        this.salt = salt;
        this.key = key;
        this.records = new ArrayList<>(records);
    }

    public static void create(Path directory, String name, char[] masterPassword)
            throws IOException, GeneralSecurityException {
        Path path = vaultPath(directory, name);
        if (Files.exists(path)) {
            throw new java.nio.file.FileAlreadyExistsException(path.toString());
        }

        byte[] salt = Encryption.generateSalt();
        SecretKey key = Encryption.deriveKey(masterPassword, salt);
        byte[] nonce = Encryption.generateNonce();
        byte[] plaintext = FileManager.serializeRecords(List.of());
        byte[] ciphertext = Encryption.encrypt(plaintext, key, nonce);
        try {
            FileManager.write(path, salt, nonce, ciphertext);
        } finally {
            java.util.Arrays.fill(plaintext, (byte) 0);
        }
    }

    public static Vault open(Path directory, String name, char[] masterPassword)
            throws IOException, GeneralSecurityException {
        Path path = vaultPath(directory, name);
        FileManager.VaultFile file = FileManager.read(path);
        SecretKey key = Encryption.deriveKey(masterPassword, file.salt());

        byte[] plaintext = Encryption.decrypt(file.ciphertext(), key, file.nonce());
        try {
            List<PasswordRecord> records = FileManager.deserializeRecords(plaintext);
            return new Vault(path, file.salt(), key, records);
        } finally {
            java.util.Arrays.fill(plaintext, (byte) 0);
        }
    }

    public void addRecord(PasswordRecord record) throws IOException, GeneralSecurityException {
        records.add(record);
        try {
            save();
        } catch (IOException | GeneralSecurityException e) {
            records.remove(records.size() - 1);
            throw e;
        }
    }

    public List<PasswordRecord> findRecords(String searchText) {
        String search = searchText.toLowerCase(Locale.ROOT);
        return records.stream()
                .filter(record -> record.getRecordName().toLowerCase(Locale.ROOT).contains(search))
                .toList();
    }

    public List<PasswordRecord> getRecords() {
        return List.copyOf(records);
    }

    private void save() throws IOException, GeneralSecurityException {
        byte[] nonce = Encryption.generateNonce();
        byte[] plaintext = FileManager.serializeRecords(records);
        try {
            byte[] ciphertext = Encryption.encrypt(plaintext, key, nonce);
            FileManager.write(filePath, salt, nonce, ciphertext);
        } finally {
            java.util.Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static Path vaultPath(Path directory, String name) {
        String safeName = name.toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9_-]", "_");
        if (safeName.isBlank()) {
            throw new IllegalArgumentException("Vault name must contain letters or numbers.");
        }
        return directory.resolve(safeName + ".vault");
    }

    @Override
    public void close() {
        // The key is managed by the Java cryptography provider.
        // Closing this object ends the authenticated session.
    }
}
