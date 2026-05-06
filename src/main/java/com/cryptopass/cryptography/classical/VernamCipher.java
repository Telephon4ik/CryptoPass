package com.cryptopass.cryptography.classical;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация шифра Вернама (одноразового блокнота).
 * Использует операцию XOR между данными и ключом.
 * Ключ должен быть той же длины, что и сообщение.
 */
public class VernamCipher implements CipherStrategy {

    /**
     * Шифрует текст с помощью операции XOR с ключом.
     *
     * @param data текст для шифрования
     * @param key ключ той же длины, что и сообщение
     * @return зашифрованные данные в формате Base64
     * @throws IllegalArgumentException если длина ключа не совпадает с длиной сообщения
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        if (key.length() != data.length()) {
            throw new IllegalArgumentException("Ключ должен быть той же длины, что и сообщение!");
        }

        byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);
        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        byte[] result = new byte[dataBytes.length];

        for (int i = 0; i < dataBytes.length; i++) {
            result[i] = (byte)(dataBytes[i] ^ keyBytes[i]);
        }

        return Base64.getEncoder().encodeToString(result);
    }

    /**
     * Расшифровывает текст с помощью операции XOR с ключом.
     * Так как шифр Вернама симметричен, используется тот же метод.
     *
     * @param data зашифрованные данные в формате Base64
     * @param key ключ той же длины, что и сообщение
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        return encrypt(data, key);
    }

    /**
     * Шифрует бинарные данные файла.
     *
     * @param data байтовый массив данных
     * @param key ключ той же длины, что и данные
     * @return зашифрованный байтовый массив
     * @throws IllegalArgumentException если длина ключа не совпадает с длиной данных
     * @throws Exception если произошла ошибка
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        if (key.length() != data.length) {
            throw new IllegalArgumentException("Ключ должен быть той же длины, что и файл!");
        }

        byte[] keyBytes = key.getBytes(StandardCharsets.UTF_8);
        byte[] result = new byte[data.length];

        for (int i = 0; i < data.length; i++) {
            result[i] = (byte)(data[i] ^ keyBytes[i]);
        }

        return result;
    }

    /**
     * Расшифровывает бинарные данные файла.
     *
     * @param data зашифрованный байтовый массив
     * @param key ключ той же длины, что и данные
     * @return расшифрованный байтовый массив
     * @throws Exception если произошла ошибка
     */
    @Override
    public byte[] decryptFile(byte[] data, String key) throws Exception {
        return encryptFile(data, key);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "Шифр Вернама";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 0;
    }
}