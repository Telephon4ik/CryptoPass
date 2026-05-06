package com.cryptopass.cryptography.stream;

import com.cryptopass.cryptography.CipherStrategy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Реализация поточного шифра E0.
 * Используется в стандарте Bluetooth для шифрования соединений.
 * Основан на четырёх регистрах сдвига с линейной обратной связью (LFSR).
 */
public class E0Strategy implements CipherStrategy {
    private final int[] LFSR1 = new int[25];
    private final int[] LFSR2 = new int[31];
    private final int[] LFSR3 = new int[33];
    private final int[] LFSR4 = new int[39];

    /**
     * Шифрует текст с помощью E0.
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
     * Расшифровывает текст с помощью E0.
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
        for (int i = 0; i < Math.min(128, keyBytes.length); i++) {
            stepAll((keyBytes[i] & 0xFF) % 2);
        }
    }

    /**
     * Выполняет шаг инициализации всех регистров.
     *
     * @param bit бит для заполнения
     */
    private void stepAll(int bit) {
        for (int i = LFSR1.length - 1; i > 0; i--) LFSR1[i] = LFSR1[i-1];
        LFSR1[0] = bit;

        for (int i = LFSR2.length - 1; i > 0; i--) LFSR2[i] = LFSR2[i-1];
        LFSR2[0] = bit;

        for (int i = LFSR3.length - 1; i > 0; i--) LFSR3[i] = LFSR3[i-1];
        LFSR3[0] = bit;

        for (int i = LFSR4.length - 1; i > 0; i--) LFSR4[i] = LFSR4[i-1];
        LFSR4[0] = bit;
    }

    /**
     * Генерирует один байт ключевого потока.
     *
     * @return сгенерированный байт
     */
    private byte generateKeystream() {
        stepLFSR1();
        stepLFSR2();
        stepLFSR3();
        stepLFSR4();

        int output = LFSR1[LFSR1.length-1] ^
                LFSR2[LFSR2.length-1] ^
                LFSR3[LFSR3.length-1] ^
                LFSR4[LFSR4.length-1];

        return (byte)(output & 1);
    }

    /**
     * Выполняет шаг первого LFSR.
     */
    private void stepLFSR1() {
        int feedback = LFSR1[24] ^ LFSR1[23] ^ LFSR1[20] ^ LFSR1[19];
        for (int i = LFSR1.length - 1; i > 0; i--) LFSR1[i] = LFSR1[i-1];
        LFSR1[0] = feedback;
    }

    /**
     * Выполняет шаг второго LFSR.
     */
    private void stepLFSR2() {
        int feedback = LFSR2[30] ^ LFSR2[26] ^ LFSR2[24] ^ LFSR2[19];
        for (int i = LFSR2.length - 1; i > 0; i--) LFSR2[i] = LFSR2[i-1];
        LFSR2[0] = feedback;
    }

    /**
     * Выполняет шаг третьего LFSR.
     */
    private void stepLFSR3() {
        int feedback = LFSR3[32] ^ LFSR3[30] ^ LFSR3[10] ^ LFSR3[0];
        for (int i = LFSR3.length - 1; i > 0; i--) LFSR3[i] = LFSR3[i-1];
        LFSR3[0] = feedback;
    }

    /**
     * Выполняет шаг четвёртого LFSR.
     */
    private void stepLFSR4() {
        int feedback = LFSR4[38] ^ LFSR4[36] ^ LFSR4[35] ^ LFSR4[33];
        for (int i = LFSR4.length - 1; i > 0; i--) LFSR4[i] = LFSR4[i-1];
        LFSR4[0] = feedback;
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
        return "E0";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return 128;
    }
}