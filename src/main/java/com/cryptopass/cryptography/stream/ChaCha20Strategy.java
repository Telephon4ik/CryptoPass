package com.cryptopass.cryptography.stream;

import com.cryptopass.cryptography.CipherStrategy;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Base64;

/**
 * Реализация поточного шифра ChaCha20.
 * Современный поточный шифр, разработанный Дэниелом Бернштейном.
 * Используется как альтернатива RC4 и AES-CTR.
 */
public class ChaCha20Strategy implements CipherStrategy {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final String ALGORITHM = "ChaCha20";

    /**
     * Шифрует текст с помощью ChaCha20.
     *
     * @param data текст для шифрования
     * @param key ключ шифрования
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        byte[] keyBytes = key.getBytes();
        byte[] iv = new byte[8];
        System.arraycopy(keyBytes, 0, iv, 0, Math.min(8, keyBytes.length));

        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("ChaCha20", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * Расшифровывает текст с помощью ChaCha20.
     *
     * @param data зашифрованные данные в формате Base64
     * @param key ключ расшифрования
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        byte[] keyBytes = key.getBytes();
        byte[] iv = new byte[8];
        System.arraycopy(keyBytes, 0, iv, 0, Math.min(8, keyBytes.length));

        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("ChaCha20", "BC");
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);

        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(data));
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        byte[] keyBytes = key.getBytes();
        byte[] iv = new byte[8];
        System.arraycopy(keyBytes, 0, iv, 0, Math.min(8, keyBytes.length));

        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("ChaCha20", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);
        return cipher.doFinal(data);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] decryptFile(byte[] data, String key) throws Exception {
        byte[] keyBytes = key.getBytes();
        byte[] iv = new byte[8];
        System.arraycopy(keyBytes, 0, iv, 0, Math.min(8, keyBytes.length));

        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        Cipher cipher = Cipher.getInstance("ChaCha20", "BC");
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);
        return cipher.doFinal(data);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "ChaCha20";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 256;
    }
}