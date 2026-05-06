package com.cryptopass.cryptography.classical;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация шифра ROT13.
 * Является частным случаем шифра Цезаря со сдвигом 13.
 * Поддерживает русский и английский алфавиты (для русского используется сдвиг 13 по 33-буквенному алфавиту).
 */
public class ROT13Cipher implements CipherStrategy {

    private static final String RUSSIAN_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ";
    private static final String RUSSIAN_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static final String ENGLISH_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String ENGLISH_LOWER = "abcdefghijklmnopqrstuvwxyz";

    /**
     * Шифрует текст с помощью ROT13.
     * Так как ROT13 симметричен, расшифровка выполняется так же.
     *
     * @param data текст для шифрования
     * @param key не используется
     * @return зашифрованный текст в формате Base64
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        StringBuilder result = new StringBuilder();

        for (char c : data.toCharArray()) {
            if (RUSSIAN_UPPER.indexOf(c) != -1) {
                int index = RUSSIAN_UPPER.indexOf(c);
                int newIndex = (index + 13) % 33;
                result.append(RUSSIAN_UPPER.charAt(newIndex));
            } else if (RUSSIAN_LOWER.indexOf(c) != -1) {
                int index = RUSSIAN_LOWER.indexOf(c);
                int newIndex = (index + 13) % 33;
                result.append(RUSSIAN_LOWER.charAt(newIndex));
            } else if (ENGLISH_UPPER.indexOf(c) != -1) {
                int index = ENGLISH_UPPER.indexOf(c);
                int newIndex = (index + 13) % 26;
                result.append(ENGLISH_UPPER.charAt(newIndex));
            } else if (ENGLISH_LOWER.indexOf(c) != -1) {
                int index = ENGLISH_LOWER.indexOf(c);
                int newIndex = (index + 13) % 26;
                result.append(ENGLISH_LOWER.charAt(newIndex));
            } else {
                result.append(c);
            }
        }

        return Base64.getEncoder().encodeToString(result.toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Расшифровывает текст ROT13.
     *
     * @param data зашифрованный текст в формате Base64
     * @param key не используется
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        return encrypt(data, key);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        String text = new String(data, StandardCharsets.UTF_8);
        String encrypted = encrypt(text, key);
        return encrypted.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] decryptFile(byte[] data, String key) throws Exception {
        String text = new String(data, StandardCharsets.UTF_8);
        String decrypted = decrypt(text, key);
        return decrypted.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "ROT13";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 0;
    }
}