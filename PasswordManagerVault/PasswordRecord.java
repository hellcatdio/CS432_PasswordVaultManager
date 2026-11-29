/**
 * Represents one website/application credential in the vault.
 */
public class PasswordRecord {
    private final String recordName;
    private final String username;
    private final String password;

    public PasswordRecord(String recordName, String username, char[] password) {
        this.recordName = recordName;
        this.username = username;
        this.password = new String(password);
    }

    public String getRecordName() {
        return recordName;
    }

    public String getUsername() {
        return username;
    }

    public String getPassword() {
        return password;
    }
}
