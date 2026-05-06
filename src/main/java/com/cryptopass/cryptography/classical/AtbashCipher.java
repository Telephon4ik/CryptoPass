package com.cryptopass.cryptography.classical;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация шифра Атбаш.
 * Заменяет каждую букву на её "зеркальное" отражение в алфавите
 * (А -> Я, Б -> Ю, A -> Z, B -> Y и т.д.).
 * Поддерживает русский и английский алфавиты.
 */
public class AtbashCipher implements CipherStrategy {

    private static final String RUSSIAN_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ";
    private static final String RUSSIAN_UPPER_REVERSED = new StringBuilder(RUSSIAN_UPPER).reverse().toString();
    private static final String RUSSIAN_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static final String RUSSIAN_LOWER_REVERSED = new StringBuilder(RUSSIAN_LOWER).reverse().toString();
    private static final String ENGLISH_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String ENGLISH_UPPER_REVERSED = new StringBuilder(ENGLISH_UPPER).reverse().toString();
    private static final String ENGLISH_LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String ENGLISH_LOWER_REVERSED = new StringBuilder(ENGLISH_LOWER).reverse().toString();

    /**
     * Шифрует текст с помощью шифра Атбаш.
     * Так как шифр симметричен, расшифровка выполняется так же.
     *
     * @param data текст для шифрования
     * @param key не используется (шифр не требует ключа)
     * @return зашифрованный текст в формате Base64
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        StringBuilder result = new StringBuilder();

        for (char c : data.toCharArray()) {
            if (RUSSIAN_UPPER.indexOf(c) != -1) {
                int index = RUSSIAN_UPPER.indexOf(c);
                result.append(RUSSIAN_UPPER_REVERSED.charAt(index));
            } else if (RUSSIAN_LOWER.indexOf(c) != -1) {
                int index = RUSSIAN_LOWER.indexOf(c);
                result.append(RUSSIAN_LOWER_REVERSED.charAt(index));
            } else if (ENGLISH_UPPER.indexOf(c) != -1) {
                int index = ENGLISH_UPPER.indexOf(c);
                result.append(ENGLISH_UPPER_REVERSED.charAt(index));
            } else if (ENGLISH_LOWER.indexOf(c) != -1) {
                int index = ENGLISH_LOWER.indexOf(c);
                result.append(ENGLISH_LOWER_REVERSED.charAt(index));
            } else {
                result.append(c);
            }
        }

        return Base64.getEncoder().encodeToString(result.toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Расшифровывает текст шифра Атбаш.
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
        return "Шифр Атбаш";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 0;
    }
}