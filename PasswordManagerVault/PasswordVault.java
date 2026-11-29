import java.io.Console;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Scanner;

/**
 * CS 432 Password Manager/Vault
 * Command-line application for creating vaults and storing encrypted records.
 */
public class PasswordVault {
    private static final Scanner INPUT = new Scanner(System.in);
    private static final Path VAULT_DIRECTORY = Path.of("vaults");

    public static void main(String[] args) {
        try {
            Files.createDirectories(VAULT_DIRECTORY);
            runMainMenu();
        } catch (Exception e) {
            System.out.println("The application encountered an error: " + e.getMessage());
        }
    }

    private static void runMainMenu() {
        boolean running = true;

        while (running) {
            System.out.println("_________________\n");
            System.out.println("          PASSWORD VAULT\n");
            System.out.println("1. Create New Vault");
            System.out.println("2. Sign In");
            System.out.println("3. Exit");

            String choice = readLine("Select an option: ");

            switch (choice) {
                case "1" -> createVault();
                case "2" -> signIn();
                case "3" -> {
                    running = false;
                    System.out.println("\nExiting - Goodbye!");
                }
                default -> System.out.println("Please enter 1, 2, or 3.");
            }
        }
    }

    private static void createVault() {
        try {
            String name = readLine("Enter a vault name: ").trim();
            if (name.isEmpty()) {
                System.out.println("Vault name cannot be empty.");
                return;
            }

            char[] masterPassword = readPassword("Create a master password: ");
            if (masterPassword.length < 8) {
                System.out.println("For this project, use a master password of at least 8 characters.");
                java.util.Arrays.fill(masterPassword, '\0');
                return;
            }

            char[] confirmation = readPassword("Confirm master password: ");
            if (!java.util.Arrays.equals(masterPassword, confirmation)) {
                System.out.println("The passwords did not match.");
                java.util.Arrays.fill(masterPassword, '\0');
                java.util.Arrays.fill(confirmation, '\0');
                return;
            }
            java.util.Arrays.fill(confirmation, '\0');

            Vault.create(VAULT_DIRECTORY, name, masterPassword);
            java.util.Arrays.fill(masterPassword, '\0');
            System.out.println("Vault created successfully!");
        } catch (java.nio.file.FileAlreadyExistsException e) {
            System.out.println("A vault with that name already exists.");
        } catch (Exception e) {
            System.out.println("Could not create vault: " + e.getMessage());
        }
    }

    private static void signIn() {
        String name = readLine("Enter your vault name: ").trim();
        if (name.isEmpty()) {
            System.out.println("Vault name cannot be empty.");
            return;
        }

        char[] masterPassword = readPassword("Enter your master password: ");
        try (Vault vault = Vault.open(VAULT_DIRECTORY, name, masterPassword)) {
            System.out.println("Sign-in successful!");
            runVaultMenu(vault);
        } catch (javax.crypto.AEADBadTagException e) {
            System.out.println("Sign-in failed. Check your vault name and master password.");
        } catch (java.nio.file.NoSuchFileException e) {
            System.out.println("No vault with that name was found.");
        } catch (Exception e) {
            System.out.println("Could not open vault: " + e.getMessage());
        } finally {
            java.util.Arrays.fill(masterPassword, '\0');
        }
    }

    private static void runVaultMenu(Vault vault) {
        boolean signedIn = true;

        while (signedIn) {
            System.out.println(" _________________\n");
            System.out.println(" VAULT MENU \n");
            System.out.println("1. Add Password Record");
            System.out.println("2. Retrieve Password Record");
            System.out.println("3. View Saved Record Names");
            System.out.println("4. Sign Out\n");

            String choice = readLine("Select an option: ");

            switch (choice) {
                case "1" -> addRecord(vault);
                case "2" -> retrieveRecord(vault);
                case "3" -> listRecords(vault);
                case "4" -> {
                    signedIn = false;
                    System.out.println("Signed out.");
                }
                default -> System.out.println("Please enter 1, 2, 3, or 4.");
            }
        }
    }

    private static void addRecord(Vault vault) {
        String recordName = readLine("Website/Application name: ").trim();
        String username = readLine("Username/email: ").trim();
        char[] password = readPassword("Password to store: ");

        if (recordName.isEmpty() || username.isEmpty() || password.length == 0) {
            System.out.println("All fields are required.");
            java.util.Arrays.fill(password, '\0');
            return;
        }

        try {
            vault.addRecord(new PasswordRecord(recordName, username, password));
            System.out.println("Password record saved.");
        } catch (Exception e) {
            System.out.println("Could not save record: " + e.getMessage());
        } finally {
            java.util.Arrays.fill(password, '\0');
        }
    }

    private static void retrieveRecord(Vault vault) {
        String searchName = readLine("Enter the website/application name: ").trim();
        List<PasswordRecord> matches = vault.findRecords(searchName);

        if (matches.isEmpty()) {
            System.out.println("No matching record was found.");
            return;
        }

        for (PasswordRecord record : matches) {
            System.out.println("\nRecord: " + record.getRecordName());
            System.out.println("Username: " + record.getUsername());
            System.out.println("Password: " + record.getPassword());
        }
    }

    private static void listRecords(Vault vault) {
        List<PasswordRecord> records = vault.getRecords();
        if (records.isEmpty()) {
            System.out.println("Your vault is empty.");
            return;
        }

        System.out.println("\nSaved records:");
        for (PasswordRecord record : records) {
            System.out.println("- " + record.getRecordName());
        }
    }

    private static String readLine(String prompt) {
        System.out.print(prompt);
        return INPUT.nextLine();
    }

    private static char[] readPassword(String prompt) {
        Console console = System.console();
        if (console != null) {
            char[] value = console.readPassword("%s", prompt);
            return value == null ? new char[0] : value;
        }

        // IDE consoles sometimes do not support masked input.
        System.out.print(prompt);
        return INPUT.nextLine().toCharArray();
    }
}
