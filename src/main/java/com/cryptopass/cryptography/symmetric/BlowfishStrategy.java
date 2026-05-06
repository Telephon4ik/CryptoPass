package com.cryptopass.cryptography.symmetric;

import com.cryptopass.cryptography.CipherStrategy;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация симметричного шифрования Blowfish.
 * Блочный шифр, разработанный Брюсом Шнайером в 1993 году.
 * Использует ключи переменной длины (до 448 бит).
 */
public class BlowfishStrategy implements CipherStrategy {
    private static final String ALGORITHM = "Blowfish";

    /**
     * Шифрует текст с помощью Blowfish.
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

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * Расшифровывает текст с помощью Blowfish.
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

        Cipher cipher = Cipher.getInstance(ALGORITHM);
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

        Cipher cipher = Cipher.getInstance(ALGORITHM);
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

        Cipher cipher = Cipher.getInstance(ALGORITHM);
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
        return "Blowfish";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 128;
    }
}