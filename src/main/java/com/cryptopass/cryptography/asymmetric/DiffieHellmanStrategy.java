package com.cryptopass.cryptography.asymmetric;

import javax.crypto.KeyAgreement;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Реализация асимметричного шифрования на основе протокола Диффи-Хеллмана (DH).
 * Использует обмен ключами для генерации общего секрета,
 * который затем применяется для XOR-шифрования данных.
 */
public class DiffieHellmanStrategy implements AsymmetricCipherStrategy {
    private static final String ALGORITHM = "DH";
    private static final int KEY_SIZE = 2048;

    /**
     * {@inheritDoc}
     */
    @Override
    public KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance(ALGORITHM);
        keyGen.initialize(KEY_SIZE);
        java.security.KeyPair pair = keyGen.generateKeyPair();

        String publicKey = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        String privateKey = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());

        return new KeyPair(publicKey, privateKey);
    }

    /**
     * {@inheritDoc}
     * Для DH шифрование выполняется путём генерации эфемерной пары ключей,
     * вычисления общего секрета и XOR-шифрования данных.
     */
    @Override
    public String encrypt(String data, String publicKeyStr) throws Exception {
        byte[] publicKeyBytes = Base64.getDecoder().decode(publicKeyStr);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
        PublicKey publicKey = keyFactory.generatePublic(keySpec);

        KeyPairGenerator ephemeralKeyGen = KeyPairGenerator.getInstance(ALGORITHM);
        ephemeralKeyGen.initialize(KEY_SIZE);
        java.security.KeyPair ephemeralPair = ephemeralKeyGen.generateKeyPair();

        KeyAgreement keyAgree = KeyAgreement.getInstance(ALGORITHM);
        keyAgree.init(ephemeralPair.getPrivate());
        keyAgree.doPhase(publicKey, true);
        byte[] sharedSecret = keyAgree.generateSecret();

        byte[] dataBytes = data.getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = new byte[dataBytes.length];
        for (int i = 0; i < dataBytes.length; i++) {
            encrypted[i] = (byte)(dataBytes[i] ^ sharedSecret[i % sharedSecret.length]);
        }

        String ephemeralPublic = Base64.getEncoder().encodeToString(ephemeralPair.getPublic().getEncoded());
        String encryptedData = Base64.getEncoder().encodeToString(encrypted);

        return ephemeralPublic + ":" + encryptedData;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String decrypt(String data, String privateKeyStr) throws Exception {
        String[] parts = data.split(":");
        if (parts.length != 2) {
            throw new IllegalArgumentException("Неверный формат зашифрованных данных");
        }

        String ephemeralPublicKeyStr = parts[0];
        String encryptedDataStr = parts[1];

        byte[] privateKeyBytes = Base64.getDecoder().decode(privateKeyStr);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
        PrivateKey privateKey = keyFactory.generatePrivate(keySpec);

        byte[] ephemeralPublicBytes = Base64.getDecoder().decode(ephemeralPublicKeyStr);
        X509EncodedKeySpec publicKeySpec = new X509EncodedKeySpec(ephemeralPublicBytes);
        PublicKey ephemeralPublicKey = keyFactory.generatePublic(publicKeySpec);

        KeyAgreement keyAgree = KeyAgreement.getInstance(ALGORITHM);
        keyAgree.init(privateKey);
        keyAgree.doPhase(ephemeralPublicKey, true);
        byte[] sharedSecret = keyAgree.generateSecret();

        byte[] encryptedData = Base64.getDecoder().decode(encryptedDataStr);
        byte[] decrypted = new byte[encryptedData.length];
        for (int i = 0; i < encryptedData.length; i++) {
            decrypted[i] = (byte)(encryptedData[i] ^ sharedSecret[i % sharedSecret.length]);
        }

        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public String getAlgorithmName() {
        return "Diffie-Hellman (DH)";
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public int getKeySize() {
        return KEY_SIZE;
    }
}