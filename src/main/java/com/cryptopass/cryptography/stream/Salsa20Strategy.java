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
 * Реализация поточного шифра Salsa20.
 * Современный поточный шифр, разработанный Дэниелом Бернштейном.
 * Является предшественником ChaCha20.
 */
public class Salsa20Strategy implements CipherStrategy {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final String ALGORITHM = "Salsa20";

    /**
     * Шифрует текст с помощью Salsa20.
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

        Cipher cipher = Cipher.getInstance("Salsa20", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * Расшифровывает текст с помощью Salsa20.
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

        Cipher cipher = Cipher.getInstance("Salsa20", "BC");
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

        Cipher cipher = Cipher.getInstance("Salsa20", "BC");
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

        Cipher cipher = Cipher.getInstance("Salsa20", "BC");
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);
        return cipher.doFinal(data);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "Salsa20";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 256;
    }
}