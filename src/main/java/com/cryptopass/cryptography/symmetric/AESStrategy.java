package com.cryptopass.cryptography.symmetric;

import com.cryptopass.cryptography.CipherStrategy;
import com.cryptopass.cryptography.EncryptionMetadata;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Реализация симметричного шифрования AES-256 в режиме GCM.
 * Обеспечивает аутентифицированное шифрование с дополнительными данными (AEAD).
 * Использует PBKDF2 для получения ключа из пароля.
 */
public class AESStrategy implements CipherStrategy {
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;
    private static final int KEY_LENGTH = 256;
    private static final int PBKDF2_ITERATIONS = 310000;
    private static final int SALT_LENGTH = 32;

    /**
     * Шифрует текст с помощью AES-256-GCM.
     *
     * @param data текст для шифрования
     * @param key пароль для генерации ключа
     * @return зашифрованные данные в формате "metadata:encrypted_data"
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        byte[] salt = generateSalt();
        byte[] iv = generateIV();

        SecretKeySpec secretKey = deriveKey(key, salt);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec);

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));

        EncryptionMetadata metadata = new EncryptionMetadata(salt, iv);
        String metadataStr = metadata.encode();
        String encryptedStr = Base64.getEncoder().encodeToString(encrypted);

        return metadataStr + ":" + encryptedStr;
    }

    /**
     * Расшифровывает текст с помощью AES-256-GCM.
     *
     * @param data зашифрованные данные в формате "metadata:encrypted_data"
     * @param key пароль для генерации ключа
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        int lastColon = data.lastIndexOf(":");
        if (lastColon == -1) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }

        String metadataStr = data.substring(0, lastColon);
        String encryptedStr = data.substring(lastColon + 1);

        EncryptionMetadata metadata = EncryptionMetadata.decode(metadataStr);
        byte[] encrypted = Base64.getDecoder().decode(encryptedStr);

        SecretKeySpec secretKey = deriveKey(key, metadata.getSalt());
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, metadata.getIv());

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);

        byte[] decrypted = cipher.doFinal(encrypted);
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /**
     * Шифрует бинарные данные файла.
     *
     * @param data байтовый массив данных
     * @param key пароль для генерации ключа
     * @return зашифрованный байтовый массив (соль + IV + зашифрованные данные)
     * @throws Exception если произошла ошибка
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        byte[] salt = generateSalt();
        byte[] iv = generateIV();

        SecretKeySpec secretKey = deriveKey(key, salt);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec);

        byte[] encrypted = cipher.doFinal(data);

        byte[] result = new byte[SALT_LENGTH + GCM_IV_LENGTH + encrypted.length];
        System.arraycopy(salt, 0, result, 0, SALT_LENGTH);
        System.arraycopy(iv, 0, result, SALT_LENGTH, GCM_IV_LENGTH);
        System.arraycopy(encrypted, 0, result, SALT_LENGTH + GCM_IV_LENGTH, encrypted.length);

        return result;
    }

    /**
     * Расшифровывает бинарные данные файла.
     *
     * @param data зашифрованный байтовый массив (соль + IV + зашифрованные данные)
     * @param key пароль для генерации ключа
     * @return расшифрованный байтовый массив
     * @throws Exception если произошла ошибка
     */
    @Override
    public byte[] decryptFile(byte[] data, String key) throws Exception {
        if (data.length < SALT_LENGTH + GCM_IV_LENGTH) {
            throw new IllegalArgumentException("Invalid encrypted file format");
        }

        byte[] salt = new byte[SALT_LENGTH];
        byte[] iv = new byte[GCM_IV_LENGTH];
        byte[] encrypted = new byte[data.length - SALT_LENGTH - GCM_IV_LENGTH];

        System.arraycopy(data, 0, salt, 0, SALT_LENGTH);
        System.arraycopy(data, SALT_LENGTH, iv, 0, GCM_IV_LENGTH);
        System.arraycopy(data, SALT_LENGTH + GCM_IV_LENGTH, encrypted, 0, encrypted.length);

        SecretKeySpec secretKey = deriveKey(key, salt);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);

        return cipher.doFinal(encrypted);
    }

    /**
     * Получает ключ шифрования из пароля с использованием PBKDF2.
     *
     * @param password пароль
     * @param salt соль
     * @return объект SecretKeySpec
     * @throws Exception если произошла ошибка
     */
    private SecretKeySpec deriveKey(String password, byte[] salt) throws Exception {
        PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH);
        SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey tempKey = keyFactory.generateSecret(keySpec);
        return new SecretKeySpec(tempKey.getEncoded(), "AES");
    }

    /**
     * Генерирует случайную соль.
     *
     * @return байтовый массив соли
     */
    private byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    /**
     * Генерирует случайный вектор инициализации.
     *
     * @return байтовый массив IV
     */
    private byte[] generateIV() {
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "AES-256-GCM";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 256;
    }
}