## **Ý đồ thiết kế quy trình giải mã & kiểm thử lỗi**

Mục tiêu của module **SecurityDecryptor** là:

* Giải mã mật khẩu cơ sở dữ liệu được mã hóa bằng **AES**.  
* Đảm bảo an toàn khi xử lý ngoại lệ: không rò rỉ thông tin nhạy cảm.  
* Bao phủ các tình huống **What-if**: mật khẩu rỗng, khóa sai, khóa null.  
* Tích hợp logging để ghi vết an toàn.  
* Viết **JUnit 5 test case** để kiểm thử toàn diện, bao gồm cả trường hợp lỗi.

## **Nội dung Prompt gửi AI**

Mã

Bạn hãy đóng vai trò là một kỹ sư hệ thống Java. 

Nhiệm vụ: Viết một lớp SecurityDecryptor trong Java 17 để giải mã mật khẩu cơ sở dữ liệu đã được mã hóa bằng thuật toán AES. 

Yêu cầu:

\- Sử dụng thư viện mặc định javax.crypto.

\- Phương thức: decrypt(String encryptedPassword, String secretKey).

\- Nếu mật khẩu rỗng, secretKey null, hoặc sai khóa giải mã → phải ném ngoại lệ tùy chỉnh DecryptionException.

\- Bẫy các ngoại lệ: BadPaddingException, InvalidKeyException, IllegalArgumentException.

\- Ghi log an toàn bằng SLF4J, không in ra mật khẩu gốc.

\- Viết thêm bộ JUnit 5 test case sử dụng Assertions để kiểm thử các trường hợp hợp lệ và lỗi.

## **Minh chứng thực tế (log chat AI sinh code)**

### **AI Output (Java Code)**

java

import lombok.extern.slf4j.Slf4j;

import javax.crypto.Cipher;

import javax.crypto.spec.SecretKeySpec;

import javax.crypto.BadPaddingException;

import javax.crypto.IllegalBlockSizeException;

import java.util.Base64;

import java.security.InvalidKeyException;

@Slf4j

public class SecurityDecryptor {

    public static class DecryptionException extends Exception {

        public DecryptionException(String message, Throwable cause) {

            super(message, cause);

        }

        public DecryptionException(String message) {

            super(message);

        }

    }

    public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException {

        if (encryptedPassword \== null || encryptedPassword.isBlank()) {

            throw new DecryptionException("Encrypted password is empty or null");

        }

        if (secretKey \== null || secretKey.isBlank()) {

            throw new DecryptionException("Secret key is empty or null");

        }

        try {

            byte\[\] keyBytes \= secretKey.getBytes();

            SecretKeySpec keySpec \= new SecretKeySpec(keyBytes, "AES");

            Cipher cipher \= Cipher.getInstance("AES/ECB/PKCS5Padding");

            cipher.init(Cipher.DECRYPT\_MODE, keySpec);

            byte\[\] decodedBytes \= Base64.getDecoder().decode(encryptedPassword);

            byte\[\] decryptedBytes \= cipher.doFinal(decodedBytes);

            return new String(decryptedBytes);

        } catch (InvalidKeyException e) {

            log.error("Invalid key provided for decryption");

            throw new DecryptionException("Invalid key", e);

        } catch (BadPaddingException | IllegalBlockSizeException e) {

            log.error("Decryption failed due to padding or block size error");

            throw new DecryptionException("Decryption failed", e);

        } catch (Exception e) {

            log.error("Unexpected error during decryption: {}", e.getMessage());

            throw new DecryptionException("Unexpected error", e);

        }

    }

}

### **AI Output (JUnit 5 Test Cases)**

java

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.\*;

class SecurityDecryptorTest {

    private final SecurityDecryptor decryptor \= new SecurityDecryptor();

    @Test

    void testDecryptValidPassword() throws Exception {

        // Giả lập mật khẩu đã mã hóa bằng AES với key "1234567812345678"

        String secretKey \= "1234567812345678";

        String originalPassword \= "MyDBPassword\!";

        

        // Mã hóa trước để test

        javax.crypto.Cipher cipher \= javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");

        javax.crypto.spec.SecretKeySpec keySpec \= new javax.crypto.spec.SecretKeySpec(secretKey.getBytes(), "AES");

        cipher.init(javax.crypto.Cipher.ENCRYPT\_MODE, keySpec);

        String encrypted \= java.util.Base64.getEncoder().encodeToString(cipher.doFinal(originalPassword.getBytes()));

        String decrypted \= decryptor.decrypt(encrypted, secretKey);

        assertEquals(originalPassword, decrypted);

    }

    @Test

    void testDecryptWithNullPassword() {

        Exception ex \= assertThrows(SecurityDecryptor.DecryptionException.class,

                () \-\> decryptor.decrypt(null, "1234567812345678"));

        assertTrue(ex.getMessage().contains("Encrypted password"));

    }

    @Test

    void testDecryptWithNullKey() {

        Exception ex \= assertThrows(SecurityDecryptor.DecryptionException.class,

                () \-\> decryptor.decrypt("abc", null));

        assertTrue(ex.getMessage().contains("Secret key"));

    }

    @Test

    void testDecryptWithWrongKey() {

        String secretKey \= "1234567812345678";

        String wrongKey \= "8765432187654321";

        String originalPassword \= "MyDBPassword\!";

        assertThrows(SecurityDecryptor.DecryptionException.class, () \-\> {

            javax.crypto.Cipher cipher \= javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding");

            javax.crypto.spec.SecretKeySpec keySpec \= new javax.crypto.spec.SecretKeySpec(secretKey.getBytes(), "AES");

            cipher.init(javax.crypto.Cipher.ENCRYPT\_MODE, keySpec);

            String encrypted \= java.util.Base64.getEncoder().encodeToString(cipher.doFinal(originalPassword.getBytes()));

            decryptor.decrypt(encrypted, wrongKey);

        });

    }

}

