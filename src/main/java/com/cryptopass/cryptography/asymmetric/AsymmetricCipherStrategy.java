package com.cryptopass.cryptography.asymmetric;

/**
 * Интерфейс стратегии асимметричного шифрования.
 * Определяет контракт для генерации ключевых пар, шифрования и расшифрования
 * с использованием публичного и приватного ключей.
 */
public interface AsymmetricCipherStrategy {

    /**
     * Генерирует пару ключей (публичный и приватный).
     *
     * @return объект KeyPair, содержащий публичный и приватный ключи в формате Base64
     * @throws Exception если произошла ошибка генерации ключей
     */
    KeyPair generateKeyPair() throws Exception;

    /**
     * Шифрует данные с использованием публичного ключа.
     *
     * @param data текстовые данные для шифрования
     * @param publicKey публичный ключ в формате Base64
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка шифрования
     */
    String encrypt(String data, String publicKey) throws Exception;

    /**
     * Расшифровывает данные с использованием приватного ключа.
     *
     * @param data зашифрованные данные в формате Base64
     * @param privateKey приватный ключ в формате Base64
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка расшифровки
     */
    String decrypt(String data, String privateKey) throws Exception;

    /**
     * Возвращает название алгоритма.
     *
     * @return название алгоритма
     */
    String getAlgorithmName();

    /**
     * Возвращает размер ключа в битах.
     *
     * @return размер ключа
     */
    int getKeySize();

    /**
     * Запись для хранения пары ключей.
     *
     * @param publicKey публичный ключ в формате Base64
     * @param privateKey приватный ключ в формате Base64
     */
    record KeyPair(String publicKey, String privateKey) {
    }
}