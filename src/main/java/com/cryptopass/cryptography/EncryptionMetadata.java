package com.cryptopass.cryptography;

import java.util.Base64;

/**
 * Класс для хранения метаданных шифрования: соль и вектор инициализации (IV).
 * Используется при шифровании данных для последующей расшифровки.
 */
public class EncryptionMetadata {
    private final byte[] salt;
    private final byte[] iv;

    /**
     * Создаёт объект метаданных шифрования.
     *
     * @param salt соль, использованная при генерации ключа
     * @param iv вектор инициализации
     */
    public EncryptionMetadata(byte[] salt, byte[] iv) {
        this.salt = salt;
        this.iv = iv;
    }

    /**
     * Возвращает соль.
     *
     * @return байтовый массив соли
     */
    public byte[] getSalt() { return salt; }

    /**
     * Возвращает вектор инициализации.
     *
     * @return байтовый массив IV
     */
    public byte[] getIv() { return iv; }

    /**
     * Кодирует метаданные в строку Base64.
     *
     * @return строка в формате "salt:iv"
     */
    public String encode() {
        String saltB64 = Base64.getEncoder().encodeToString(salt);
        String ivB64 = Base64.getEncoder().encodeToString(iv);
        return saltB64 + ":" + ivB64;
    }

    /**
     * Декодирует метаданные из строки.
     *
     * @param encoded строка в формате "salt:iv"
     * @return объект EncryptionMetadata
     * @throws IllegalArgumentException если формат строки неверен
     */
    public static EncryptionMetadata decode(String encoded) {
        String[] parts = encoded.split(":");
        if (parts.length != 2) {
            throw new IllegalArgumentException("Invalid metadata format");
        }
        byte[] salt = Base64.getDecoder().decode(parts[0]);
        byte[] iv = Base64.getDecoder().decode(parts[1]);
        return new EncryptionMetadata(salt, iv);
    }
}