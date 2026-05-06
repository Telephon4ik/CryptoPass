package com.cryptopass.cryptography;

/**
 * Интерфейс стратегии шифрования для всех криптографических алгоритмов.
 * Определяет контракт для шифрования и расшифрования как текстовых данных,
 * так и бинарных файлов.
 */
public interface CipherStrategy {

    /**
     * Шифрует текстовые данные с использованием указанного ключа.
     *
     * @param data текстовые данные для шифрования
     * @param key ключ шифрования
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка в процессе шифрования
     */
    String encrypt(String data, String key) throws Exception;

    /**
     * Расшифровывает текстовые данные с использованием указанного ключа.
     *
     * @param data зашифрованные данные в формате Base64
     * @param key ключ расшифрования
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка в процессе расшифрования
     */
    String decrypt(String data, String key) throws Exception;

    /**
     * Шифрует бинарные данные файла.
     *
     * @param data байтовый массив данных файла
     * @param key ключ шифрования
     * @return зашифрованный байтовый массив
     * @throws Exception если произошла ошибка в процессе шифрования
     */
    byte[] encryptFile(byte[] data, String key) throws Exception;

    /**
     * Расшифровывает бинарные данные файла.
     *
     * @param data зашифрованный байтовый массив
     * @param key ключ расшифрования
     * @return расшифрованный байтовый массив
     * @throws Exception если произошла ошибка в процессе расшифрования
     */
    byte[] decryptFile(byte[] data, String key) throws Exception;

    /**
     * Возвращает название алгоритма шифрования.
     *
     * @return название алгоритма
     */
    String getAlgorithmName();

    /**
     * Возвращает размер ключа в битах.
     *
     * @return размер ключа (0 если ключ не требуется или переменной длины)
     */
    int getKeySize();
}