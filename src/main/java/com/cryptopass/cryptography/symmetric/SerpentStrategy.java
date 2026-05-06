package com.cryptopass.cryptography.symmetric;

import com.cryptopass.cryptography.CipherStrategy;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Base64;

/**
 * Реализация симметричного шифрования Serpent.
 * Блочный шифр, разработанный для конкурса AES.
 * Использует 32 раунда и размер блока 128 бит.
 */
public class SerpentStrategy implements CipherStrategy {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    private static final String ALGORITHM = "Serpent";

    /**
     * Шифрует текст с помощью Serpent.
     *
     * @param data текст для шифрования
     * @param key ключ шифрования
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        byte[] keyBytes = getPaddedKeyBytes(key);
        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);

        Cipher cipher = Cipher.getInstance(ALGORITHM + "/ECB/PKCS5Padding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * Расшифровывает текст с помощью Serpent.
     *
     * @param data зашифрованные данные в формате Base64
     * @param key ключ расшифрования
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        byte[] keyBytes = getPaddedKeyBytes(key);
        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);

        Cipher cipher = Cipher.getInstance(ALGORITHM + "/ECB/PKCS5Padding", "BC");
        cipher.init(Cipher.DECRYPT_MODE, secretKey);

        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(data));
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /**
     * Шифрует бинарные данные файла.
     *
     * @param data байтовый массив данных
     * @param key ключ шифрования
     * @return зашифрованный байтовый массив
     * @throws Exception если произошла ошибка
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        byte[] keyBytes = getPaddedKeyBytes(key);
        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);

        Cipher cipher = Cipher.getInstance(ALGORITHM + "/ECB/PKCS5Padding", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        return cipher.doFinal(data);
    }

    /**
     * Расшифровывает бинарные данные файла.
     *
     * @param data зашифрованный байтовый массив
     * @param key ключ расшифрования
     * @return расшифрованный байтовый массив
     * @throws Exception если произошла ошибка
     */
    @Override
    public byte[] decryptFile(byte[] data, String key) throws Exception {
        byte[] keyBytes = getPaddedKeyBytes(key);
        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, ALGORITHM);

        Cipher cipher = Cipher.getInstance(ALGORITHM + "/ECB/PKCS5Padding", "BC");
        cipher.init(Cipher.DECRYPT_MODE, secretKey);
        return cipher.doFinal(data);
    }

    /**
     * Дополняет ключ до минимальной длины 16 байт.
     *
     * @param key исходный ключ
     * @return дополненный ключ
     */
    private byte[] getPaddedKeyBytes(String key) {
        byte[] keyBytes = key.getBytes();
        if (keyBytes.length < 16) {
            byte[] padded = new byte[16];
            System.arraycopy(keyBytes, 0, padded, 0, keyBytes.length);
            keyBytes = padded;
        }
        return keyBytes;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "Serpent";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 256;
    }
}