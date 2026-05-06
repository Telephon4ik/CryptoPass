package com.cryptopass.models;

/**
 * Класс конфигурации криптографических параметров.
 * Хранит соль, вектор инициализации (IV), алгоритм шифрования,
 * количество итераций PBKDF2 и длину ключа.
 */
public class CryptoConfig {
    private byte[] salt;
    private byte[] iv;
    private String algorithm;
    private int iterations;
    private int keyLength;

    /**
     * Создаёт объект конфигурации шифрования.
     *
     * @param salt соль для PBKDF2
     * @param iv вектор инициализации
     * @param algorithm название алгоритма шифрования
     * @param iterations количество итераций PBKDF2
     * @param keyLength длина ключа в битах
     */
    public CryptoConfig(byte[] salt, byte[] iv, String algorithm, int iterations, int keyLength) {
        this.salt = salt;
        this.iv = iv;
        this.algorithm = algorithm;
        this.iterations = iterations;
        this.keyLength = keyLength;
    }

    /**
     * Возвращает соль.
     *
     * @return байтовый массив соли
     */
    public byte[] getSalt() { return salt; }

    /**
     * Устанавливает соль.
     *
     * @param salt байтовый массив соли
     */
    public void setSalt(byte[] salt) { this.salt = salt; }

    /**
     * Возвращает вектор инициализации.
     *
     * @return байтовый массив IV
     */
    public byte[] getIv() { return iv; }

    /**
     * Устанавливает вектор инициализации.
     *
     * @param iv байтовый массив IV
     */
    public void setIv(byte[] iv) { this.iv = iv; }

    /**
     * Возвращает название алгоритма шифрования.
     *
     * @return название алгоритма
     */
    public String getAlgorithm() { return algorithm; }

    /**
     * Устанавливает название алгоритма шифрования.
     *
     * @param algorithm название алгоритма
     */
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }

    /**
     * Возвращает количество итераций PBKDF2.
     *
     * @return количество итераций
     */
    public int getIterations() { return iterations; }

    /**
     * Устанавливает количество итераций PBKDF2.
     *
     * @param iterations количество итераций
     */
    public void setIterations(int iterations) { this.iterations = iterations; }

    /**
     * Возвращает длину ключа в битах.
     *
     * @return длина ключа
     */
    public int getKeyLength() { return keyLength; }

    /**
     * Устанавливает длину ключа в битах.
     *
     * @param keyLength длина ключа
     */
    public void setKeyLength(int keyLength) { this.keyLength = keyLength; }
}