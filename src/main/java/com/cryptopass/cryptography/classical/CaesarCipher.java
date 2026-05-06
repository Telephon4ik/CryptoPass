package com.cryptopass.cryptography.classical;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация шифра Цезаря.
 * Сдвигает каждую букву в тексте на фиксированное количество позиций.
 * Поддерживает русский и английский алфавиты.
 * По умолчанию используется сдвиг 3, но может быть задан пользователем.
 */
public class CaesarCipher implements CipherStrategy {
    private static final int SHIFT = 3;

    private static final String RUSSIAN_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ";
    private static final String RUSSIAN_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя";
    private static final String ENGLISH_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String ENGLISH_LOWER = "abcdefghijklmnopqrstuvwxyz";

    /**
     * Шифрует текст с помощью шифра Цезаря.
     *
     * @param data текст для шифрования
     * @param key ключ (сдвиг, число от 1 до 25, опционально)
     * @return зашифрованный текст в формате Base64
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        int shift = key.isEmpty() ? SHIFT : Integer.parseInt(key) % 26;
        String encrypted = applyShift(data, shift, true);
        return Base64.getEncoder().encodeToString(encrypted.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Расшифровывает текст шифра Цезаря.
     *
     * @param data зашифрованный текст в формате Base64
     * @param key ключ (сдвиг, число от 1 до 25, опционально)
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(data);
        String text = new String(decoded, StandardCharsets.UTF_8);

        int shift = key.isEmpty() ? SHIFT : Integer.parseInt(key) % 26;
        return applyShift(text, shift, false);
    }

    /**
     * Применяет сдвиг к тексту.
     *
     * @param text исходный текст
     * @param shift величина сдвига
     * @param encrypt true для шифрования, false для расшифровки
     * @return преобразованный текст
     */
    private String applyShift(String text, int shift, boolean encrypt) {
        StringBuilder result = new StringBuilder();
        int actualShift = encrypt ? shift : -shift;

        for (char c : text.toCharArray()) {
            if (RUSSIAN_UPPER.indexOf(c) != -1) {
                int index = RUSSIAN_UPPER.indexOf(c);
                int newIndex = (index + actualShift + 33) % 33;
                result.append(RUSSIAN_UPPER.charAt(newIndex));
            } else if (RUSSIAN_LOWER.indexOf(c) != -1) {
                int index = RUSSIAN_LOWER.indexOf(c);
                int newIndex = (index + actualShift + 33) % 33;
                result.append(RUSSIAN_LOWER.charAt(newIndex));
            } else if (ENGLISH_UPPER.indexOf(c) != -1) {
                int index = ENGLISH_UPPER.indexOf(c);
                int newIndex = (index + actualShift + 26) % 26;
                result.append(ENGLISH_UPPER.charAt(newIndex));
            } else if (ENGLISH_LOWER.indexOf(c) != -1) {
                int index = ENGLISH_LOWER.indexOf(c);
                int newIndex = (index + actualShift + 26) % 26;
                result.append(ENGLISH_LOWER.charAt(newIndex));
            } else {
                result.append(c);
            }
        }
        return result.toString();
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
        return "Шифр Цезаря";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 0;
    }
}