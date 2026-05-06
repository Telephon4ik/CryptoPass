package com.cryptopass.cryptography;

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
 * Унифицированный криптографический сервис для операций с мастер-ключом.
 * Использует AES-GCM для шифрования и расшифрования данных.
 * Реализован как синглтон.
 */
public class CryptoService {

    public static final String AES_GCM_ALGORITHM = "AES/GCM/NoPadding";
    public static final int GCM_TAG_LENGTH = 128;
    public static final int GCM_IV_LENGTH = 12;
    public static final int KEY_LENGTH = 256;
    public static final int PBKDF2_ITERATIONS = 310000;
    private static final int SALT_LENGTH = 32;

    private static CryptoService instance;
    private SecretKey masterKey;

    private CryptoService() {}

    /**
     * Возвращает единственный экземпляр сервиса.
     *
     * @return экземпляр CryptoService
     */
    public static synchronized CryptoService getInstance() {
        if (instance == null) {
            instance = new CryptoService();
        }
        return instance;
    }

    /**
     * Инициализирует мастер-ключ на основе пароля и соли.
     *
     * @param password пароль для генерации ключа
     * @param salt соль для PBKDF2
     * @throws Exception если произошла ошибка инициализации
     */
    public void initMasterKey(char[] password, byte[] salt) throws Exception {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Пароль не может быть пустым");
        }

        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey tmp = factory.generateSecret(spec);
        masterKey = new SecretKeySpec(tmp.getEncoded(), "AES");
    }

    /**
     * Генерирует случайную соль для PBKDF2.
     *
     * @return байтовый массив соли
     */
    public byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    /**
     * Шифрует текстовые данные с использованием мастер-ключа.
     *
     * @param data текст для шифрования
     * @return зашифрованные данные в формате Base64 (IV + зашифрованные данные)
     * @throws IllegalStateException если мастер-ключ не инициализирован
     * @throws RuntimeException если произошла ошибка шифрования
     */
    public String encrypt(String data) {
        if (masterKey == null) {
            throw new IllegalStateException("Мастер-ключ не инициализирован");
        }
        if (data == null) {
            throw new IllegalArgumentException("Данные не могут быть null");
        }

        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            new SecureRandom().nextBytes(iv);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

            Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, gcmSpec);

            byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));

            byte[] combined = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

            return Base64.getEncoder().encodeToString(combined);
        } catch (Exception e) {
            throw new RuntimeException("Ошибка шифрования", e);
        }
    }

    /**
     * Шифрует бинарные данные с использованием мастер-ключа.
     *
     * @param data байтовый массив для шифрования
     * @return зашифрованный байтовый массив (IV + зашифрованные данные)
     * @throws IllegalStateException если мастер-ключ не инициализирован
     * @throws RuntimeException если произошла ошибка шифрования
     */
    public byte[] encryptBytes(byte[] data) {
        if (masterKey == null) {
            throw new IllegalStateException("Мастер-ключ не инициализирован");
        }
        if (data == null) {
            throw new IllegalArgumentException("Данные не могут быть null");
        }

        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            new SecureRandom().nextBytes(iv);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

            Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, gcmSpec);

            byte[] encrypted = cipher.doFinal(data);

            byte[] combined = new byte[iv.length + encrypted.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

            return combined;
        } catch (Exception e) {
            throw new RuntimeException("Ошибка шифрования", e);
        }
    }

    /**
     * Расшифровывает текстовые данные с использованием мастер-ключа.
     *
     * @param encryptedData зашифрованные данные в формате Base64
     * @return расшифрованный текст
     * @throws IllegalStateException если мастер-ключ не инициализирован
     * @throws RuntimeException если произошла ошибка расшифровки
     */
    public String decrypt(String encryptedData) {
        if (masterKey == null) {
            throw new IllegalStateException("Мастер-ключ не инициализирован");
        }
        if (encryptedData == null) {
            throw new IllegalArgumentException("Данные не могут быть null");
        }

        try {
            byte[] combined = Base64.getDecoder().decode(encryptedData);

            byte[] iv = new byte[GCM_IV_LENGTH];
            byte[] encrypted = new byte[combined.length - GCM_IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH);
            System.arraycopy(combined, GCM_IV_LENGTH, encrypted, 0, encrypted.length);

            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, gcmSpec);

            byte[] decrypted = cipher.doFinal(encrypted);
            return new String(decrypted, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("Ошибка расшифровки", e);
        }
    }

    /**
     * Расшифровывает бинарные данные с использованием мастер-ключа.
     *
     * @param combinedData зашифрованный байтовый массив (IV + зашифрованные данные)
     * @return расшифрованный байтовый массив
     * @throws IllegalStateException если мастер-ключ не инициализирован
     * @throws RuntimeException если произошла ошибка расшифровки
     */
    public byte[] decryptBytes(byte[] combinedData) {
        if (masterKey == null) {
            throw new IllegalStateException("Мастер-ключ не инициализирован");
        }
        if (combinedData == null || combinedData.length < GCM_IV_LENGTH) {
            throw new IllegalArgumentException("Некорректные данные");
        }

        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            byte[] encrypted = new byte[combinedData.length - GCM_IV_LENGTH];
            System.arraycopy(combinedData, 0, iv, 0, GCM_IV_LENGTH);
            System.arraycopy(combinedData, GCM_IV_LENGTH, encrypted, 0, encrypted.length);

            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, gcmSpec);

            return cipher.doFinal(encrypted);
        } catch (Exception e) {
            throw new RuntimeException("Ошибка расшифровки", e);
        }
    }

    /**
     * Проверяет, инициализирован ли мастер-ключ.
     *
     * @return true если ключ инициализирован, иначе false
     */
    public boolean isMasterKeySet() {
        return masterKey != null;
    }

    /**
     * Очищает мастер-ключ из памяти.
     */
    public void clearMasterKey() {
        if (masterKey != null) {
            masterKey = null;
        }
    }
}