package com.cryptopass.cryptography.classical;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация шифра Виженера.
 * Использует ключевое слово для циклического сдвига букв.
 * Поддерживает русский и английский алфавиты.
 */
public class VigenereCipher implements CipherStrategy {

    private static final String RUSSIAN_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ";
    private static final String RUSSIAN_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static final String ENGLISH_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String ENGLISH_LOWER = "abcdefghijklmnopqrstuvwxyz";

    /**
     * Шифрует текст с помощью шифра Виженера.
     *
     * @param data текст для шифрования
     * @param key ключевое слово
     * @return зашифрованный текст в формате Base64
     * @throws IllegalArgumentException если ключ пустой
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("Ключ не может быть пустым");
        }

        String encrypted = vigenereCipher(data, key, true);
        return Base64.getEncoder().encodeToString(encrypted.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Расшифровывает текст шифра Виженера.
     *
     * @param data зашифрованный текст в формате Base64
     * @param key ключевое слово
     * @return расшифрованный текст
     * @throws IllegalArgumentException если ключ пустой
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("Ключ не может быть пустым");
        }

        byte[] decoded = Base64.getDecoder().decode(data);
        String text = new String(decoded, StandardCharsets.UTF_8);

        return vigenereCipher(text, key, false);
    }

    /**
     * Основной метод шифрования/расшифровки Виженера.
     *
     * @param text текст для обработки
     * @param key ключевое слово
     * @param encrypt true - шифрование, false - расшифровка
     * @return обработанный текст
     */
    private String vigenereCipher(String text, String key, boolean encrypt) {
        StringBuilder result = new StringBuilder();
        int keyIndex = 0;
        int keyLength = key.length();

        for (char c : text.toCharArray()) {
            char keyChar = key.charAt(keyIndex % keyLength);
            int shift = getShift(keyChar);

            if (encrypt) {
                result.append(shiftChar(c, shift));
            } else {
                result.append(shiftChar(c, -shift));
            }

            if (isLetter(c)) {
                keyIndex++;
            }
        }

        return result.toString();
    }

    /**
     * Сдвигает символ на указанное количество позиций.
     *
     * @param c исходный символ
     * @param shift величина сдвига
     * @return преобразованный символ
     */
    private char shiftChar(char c, int shift) {
        int russUpperIndex = RUSSIAN_UPPER.indexOf(c);
        if (russUpperIndex != -1) {
            int newIndex = (russUpperIndex + shift) % 33;
            if (newIndex < 0) newIndex += 33;
            return RUSSIAN_UPPER.charAt(newIndex);
        }

        int russLowerIndex = RUSSIAN_LOWER.indexOf(c);
        if (russLowerIndex != -1) {
            int newIndex = (russLowerIndex + shift) % 33;
            if (newIndex < 0) newIndex += 33;
            return RUSSIAN_LOWER.charAt(newIndex);
        }

        int engUpperIndex = ENGLISH_UPPER.indexOf(c);
        if (engUpperIndex != -1) {
            int newIndex = (engUpperIndex + shift) % 26;
            if (newIndex < 0) newIndex += 26;
            return ENGLISH_UPPER.charAt(newIndex);
        }

        int engLowerIndex = ENGLISH_LOWER.indexOf(c);
        if (engLowerIndex != -1) {
            int newIndex = (engLowerIndex + shift) % 26;
            if (newIndex < 0) newIndex += 26;
            return ENGLISH_LOWER.charAt(newIndex);
        }

        return c;
    }

    /**
     * Определяет, является ли символ буквой поддерживаемого алфавита.
     *
     * @param c проверяемый символ
     * @return true если символ является буквой
     */
    private boolean isLetter(char c) {
        return RUSSIAN_UPPER.indexOf(c) != -1 ||
                RUSSIAN_LOWER.indexOf(c) != -1 ||
                ENGLISH_UPPER.indexOf(c) != -1 ||
                ENGLISH_LOWER.indexOf(c) != -1;
    }

    /**
     * Получает величину сдвига для символа ключа.
     *
     * @param keyChar символ ключа
     * @return величина сдвига
     */
    private int getShift(char keyChar) {
        int russUpperIndex = RUSSIAN_UPPER.indexOf(keyChar);
        if (russUpperIndex != -1) {
            return russUpperIndex;
        }

        int russLowerIndex = RUSSIAN_LOWER.indexOf(keyChar);
        if (russLowerIndex != -1) {
            return russLowerIndex;
        }

        int engUpperIndex = ENGLISH_UPPER.indexOf(keyChar);
        if (engUpperIndex != -1) {
            return engUpperIndex;
        }

        int engLowerIndex = ENGLISH_LOWER.indexOf(keyChar);
        if (engLowerIndex != -1) {
            return engLowerIndex;
        }

        return 0;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("Ключ не может быть пустым");
        }

        String text = new String(data, StandardCharsets.UTF_8);
        String encrypted = encrypt(text, key);
        return encrypted.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] decryptFile(byte[] data, String key) throws Exception {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("Ключ не может быть пустым");
        }

        String text = new String(data, StandardCharsets.UTF_8);
        String decrypted = decrypt(text, key);
        return decrypted.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "Шифр Виженера";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 0;
    }
}