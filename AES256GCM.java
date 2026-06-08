import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Scanner;

public class AES256CM{
    private static final int GCM_TAG_LENGTH = 128;
    public static String SHA256_Module(String inputs){
        try {
            MessageDigest V0 = MessageDigest.getInstance("SHA-256");
            byte[] SHA256_bytes = V0.digest(inputs.getBytes());
            StringBuilder Hex = new StringBuilder(2 * SHA256_bytes.length);
            for(int i = 0; i < SHA256_bytes.length;i++){
                String hex1 = Integer.toHexString(0xff & SHA256_bytes[i]);
                if(hex1.length() == 1){
                    Hex.append('0');
                }
                Hex.append(hex1);
            }
            return Hex.toString();
        }catch (NoSuchAlgorithmException e){
            e.printStackTrace();
            return  null;
        }
    }
    public static String encrypt(String plaintext, String AES_Key, String AES_iv) throws Exception {
        byte[] key = AES_Key.getBytes(StandardCharsets.UTF_8);
        byte[] iv = AES_iv.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec =
                new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);
        byte[] encrypted =
                cipher.doFinal(
                        plaintext.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }
    public static String decrypt(String base64Ciphertext, String AES_Key, String AES_iv) throws Exception {
        byte[] key = AES_Key.getBytes(StandardCharsets.UTF_8);
        byte[] iv = AES_iv.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec =
                new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);
        byte[] decrypted =
                cipher.doFinal(
                        Base64.getDecoder().decode(base64Ciphertext));
        return new String(decrypted, StandardCharsets.UTF_8);
    }
    public static void main(String[] args) throws Exception {
        Scanner scanner = new Scanner(System.in);
        System.out.print("Enter AES-256 Key (32 ASCII chars): ");
        String AES_Key = scanner.nextLine();
        String AES_iv = "0";
        for(int a = 0;a < 5000000;a++){
            AES_iv = SHA256_Module(AES_Key);
        }
        AES_iv = AES_iv.substring(0,12);
        if (AES_Key.length() != 32) {
            throw new IllegalArgumentException(
                    "Key must be exactly 32 ASCII characters."
            );
        }
        if (AES_iv.length() != 12) {
            throw new IllegalArgumentException(
                    "IV must be exactly 12 ASCII characters."
            );
        }
        System.out.print("Enter Plaintext: ");
        String plaintext = scanner.nextLine();
        String ciphertext = encrypt(plaintext, AES_Key, AES_iv);
        System.out.println("\nEncrypted (Base64):");
        System.out.println(ciphertext);

        String decrypted = decrypt(ciphertext, AES_Key, AES_iv);
        System.out.println("\nDecrypted:");
        System.out.println(decrypted);
    }
}