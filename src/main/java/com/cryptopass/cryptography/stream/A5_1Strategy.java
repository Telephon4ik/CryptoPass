package com.cryptopass.cryptography.stream;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация поточного шифра A5/1.
 * Используется в стандарте GSM для шифрования голосовых вызовов.
 * Основан на трёх регистрах сдвига с линейной обратной связью (LFSR).
 */
public class A5_1Strategy implements CipherStrategy {
    private static final int[] CLOCK_BITS = {8, 10, 10};

    private final int[] register1 = new int[19];
    private final int[] register2 = new int[22];
    private final int[] register3 = new int[23];

    /**
     * Шифрует текст с помощью A5/1.
     *
     * @param data текст для шифрования
     * @param key ключ шифрования
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка
     */
    @Override
    public String encrypt(String data, String key) throws Exception {
        initRegisters(key);
        byte[] plaintext = data.getBytes(StandardCharsets.UTF_8);
        byte[] ciphertext = new byte[plaintext.length];

        for (int i = 0; i < plaintext.length; i++) {
            byte keystream = generateKeystream();
            ciphertext[i] = (byte)(plaintext[i] ^ keystream);
        }

        return Base64.getEncoder().encodeToString(ciphertext);
    }

    /**
     * Расшифровывает текст с помощью A5/1.
     *
     * @param data зашифрованные данные в формате Base64
     * @param key ключ расшифрования
     * @return расшифрованный текст
     * @throws Exception если произошла ошибка
     */
    @Override
    public String decrypt(String data, String key) throws Exception {
        initRegisters(key);
        byte[] ciphertext = Base64.getDecoder().decode(data);
        byte[] plaintext = new byte[ciphertext.length];

        for (int i = 0; i < ciphertext.length; i++) {
            byte keystream = generateKeystream();
            plaintext[i] = (byte)(ciphertext[i] ^ keystream);
        }

        return new String(plaintext, StandardCharsets.UTF_8);
    }

    /**
     * Инициализирует регистры на основе ключа.
     *
     * @param key ключ для инициализации
     */
    private void initRegisters(String key) {
        byte[] keyBytes = key.getBytes();
        for (int i = 0; i < Math.min(64, keyBytes.length); i++) {
            stepRegisters((keyBytes[i] & 0xFF) % 2);
        }
    }

    /**
     * Выполняет шаг инициализации всех регистров.
     *
     * @param bit бит для заполнения
     */
    private void stepRegisters(int bit) {
        for (int i = register1.length - 1; i > 0; i--) {
            register1[i] = register1[i-1];
        }
        register1[0] = bit;

        for (int i = register2.length - 1; i > 0; i--) {
            register2[i] = register2[i-1];
        }
        register2[0] = bit;

        for (int i = register3.length - 1; i > 0; i--) {
            register3[i] = register3[i-1];
        }
        register3[0] = bit;
    }

    /**
     * Генерирует один байт ключевого потока.
     *
     * @return сгенерированный байт
     */
    private byte generateKeystream() {
        int majority = (register1[CLOCK_BITS[0]] & register2[CLOCK_BITS[1]]) |
                (register2[CLOCK_BITS[1]] & register3[CLOCK_BITS[2]]) |
                (register3[CLOCK_BITS[2]] & register1[CLOCK_BITS[0]]);

        if (register1[CLOCK_BITS[0]] == majority) stepRegister1();
        if (register2[CLOCK_BITS[1]] == majority) stepRegister2();
        if (register3[CLOCK_BITS[2]] == majority) stepRegister3();

        return (byte)((register1[register1.length-1] ^
                register2[register2.length-1] ^
                register3[register3.length-1]) & 1);
    }

    /**
     * Выполняет шаг первого регистра.
     */
    private void stepRegister1() {
        int feedback = register1[13] ^ register1[16] ^ register1[17] ^ register1[18];
        for (int i = register1.length - 1; i > 0; i--) {
            register1[i] = register1[i-1];
        }
        register1[0] = feedback;
    }

    /**
     * Выполняет шаг второго регистра.
     */
    private void stepRegister2() {
        int feedback = register2[20] ^ register2[21];
        for (int i = register2.length - 1; i > 0; i--) {
            register2[i] = register2[i-1];
        }
        register2[0] = feedback;
    }

    /**
     * Выполняет шаг третьего регистра.
     */
    private void stepRegister3() {
        int feedback = register3[7] ^ register3[20] ^ register3[21] ^ register3[22];
        for (int i = register3.length - 1; i > 0; i--) {
            register3[i] = register3[i-1];
        }
        register3[0] = feedback;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] encryptFile(byte[] data, String key) throws Exception {
        initRegisters(key);
        byte[] encrypted = new byte[data.length];

        for (int i = 0; i < data.length; i++) {
            byte keystream = generateKeystream();
            encrypted[i] = (byte)(data[i] ^ keystream);
        }

        return encrypted;
    }

    /**
     * {@inheritDoc}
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
        return "A5/1";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 64;
    }
}