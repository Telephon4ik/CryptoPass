package com.cryptopass.controllers;

import com.cryptopass.cryptography.asymmetric.AsymmetricCipherStrategy;
import com.cryptopass.cryptography.asymmetric.DiffieHellmanStrategy;
import com.cryptopass.cryptography.asymmetric.ECCStrategy;
import com.cryptopass.cryptography.asymmetric.ElGamalStrategy;
import com.cryptopass.cryptography.asymmetric.RSAStrategy;
import com.cryptopass.utils.LoggerConfig;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;

import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;

/**
 * Контроллер для асимметричного шифрования.
 * Предоставляет функционал генерации ключевых пар (RSA, ECC, DH, ElGamal),
 * шифрования и расшифрования текста с использованием асимметричных алгоритмов.
 */
public class AsymmetricCryptoController {

    private static final Logger LOGGER = LoggerConfig.getLogger(AsymmetricCryptoController.class);

    @FXML private ComboBox<String> asymmetricAlgorithmCombo;
    @FXML private TextArea publicKeyArea;
    @FXML private TextArea privateKeyArea;
    @FXML private TextArea asymmetricInputArea;
    @FXML private TextArea asymmetricOutputArea;
    @FXML private Label asymmetricKeySizeLabel;

    private Map<String, AsymmetricCipherStrategy> asymmetricStrategies;

    /**
     * Инициализирует контроллер после загрузки FXML.
     * Настраивает доступные алгоритмы асимметричного шифрования и обработчики событий.
     */
    @FXML
    public void initialize() {
        LOGGER.info("Инициализация контроллера асимметричного шифрования");
        initializeAsymmetricCiphers();
        asymmetricAlgorithmCombo.setOnAction(e -> updateKeySize());
        updateKeySize();
    }

    /**
     * Инициализирует карту доступных асимметричных алгоритмов шифрования.
     */
    private void initializeAsymmetricCiphers() {
        asymmetricStrategies = new HashMap<>();
        asymmetricStrategies.put("RSA", new RSAStrategy());
        asymmetricStrategies.put("ECC (Elliptic Curve)", new ECCStrategy());
        asymmetricStrategies.put("Diffie-Hellman (DH)", new DiffieHellmanStrategy());
        asymmetricStrategies.put("ElGamal", new ElGamalStrategy());

        asymmetricAlgorithmCombo.getItems().addAll(asymmetricStrategies.keySet());
        asymmetricAlgorithmCombo.setValue("RSA");
    }

    /**
     * Обновляет отображение размера ключа для выбранного алгоритма.
     */
    private void updateKeySize() {
        String selected = asymmetricAlgorithmCombo.getValue();
        if (selected != null && asymmetricStrategies.containsKey(selected)) {
            int size = asymmetricStrategies.get(selected).getKeySize();
            asymmetricKeySizeLabel.setText("Размер ключа: " + size + " бит");
        }
    }

    /**
     * Генерирует новую пару ключей (публичный и приватный) для выбранного алгоритма.
     */
    @FXML
    private void generateAsymmetricKeys() {
        String algorithm = asymmetricAlgorithmCombo.getValue();
        LOGGER.info("Генерация ключей для алгоритма: " + algorithm);

        try {
            AsymmetricCipherStrategy strategy = asymmetricStrategies.get(algorithm);
            AsymmetricCipherStrategy.KeyPair keys = strategy.generateKeyPair();
            publicKeyArea.setText(keys.publicKey());
            privateKeyArea.setText(keys.privateKey());
            showAlert(Alert.AlertType.INFORMATION, "Успех",
                    "Ключи успешно сгенерированы!\n\nПубличный ключ: для ШИФРОВАНИЯ\nПриватный ключ: для РАСШИФРОВКИ");
        } catch (Exception e) {
            LOGGER.severe("Ошибка генерации ключей: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка генерации ключей: " + e.getMessage());
        }
    }

    /**
     * Шифрует текст из поля ввода с использованием публичного ключа выбранного алгоритма.
     */
    @FXML
    private void encryptAsymmetric() {
        String algorithm = asymmetricAlgorithmCombo.getValue();
        LOGGER.info("Асимметричное шифрование алгоритмом: " + algorithm);

        try {
            AsymmetricCipherStrategy strategy = asymmetricStrategies.get(algorithm);
            String publicKey = publicKeyArea.getText();
            if (publicKey.isEmpty()) {
                showAlert(Alert.AlertType.WARNING, "Предупреждение", "Сначала сгенерируйте публичный ключ!");
                return;
            }
            if (asymmetricInputArea.getText().isEmpty()) {
                showAlert(Alert.AlertType.WARNING, "Предупреждение", "Введите текст для шифрования!");
                return;
            }
            String encrypted = strategy.encrypt(asymmetricInputArea.getText(), publicKey);
            asymmetricOutputArea.setText(encrypted);
            showAlert(Alert.AlertType.INFORMATION, "Успех", "Текст успешно зашифрован!");
        } catch (Exception e) {
            LOGGER.severe("Ошибка шифрования: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка шифрования: " + e.getMessage());
        }
    }

    /**
     * Расшифровывает текст из поля ввода с использованием приватного ключа выбранного алгоритма.
     */
    @FXML
    private void decryptAsymmetric() {
        String algorithm = asymmetricAlgorithmCombo.getValue();
        LOGGER.info("Асимметричное расшифрование алгоритмом: " + algorithm);

        try {
            AsymmetricCipherStrategy strategy = asymmetricStrategies.get(algorithm);
            String privateKey = privateKeyArea.getText();
            if (privateKey.isEmpty()) {
                showAlert(Alert.AlertType.WARNING, "Предупреждение", "Сначала сгенерируйте приватный ключ!");
                return;
            }
            if (asymmetricInputArea.getText().isEmpty()) {
                showAlert(Alert.AlertType.WARNING, "Предупреждение", "Введите зашифрованный текст!");
                return;
            }
            String decrypted = strategy.decrypt(asymmetricInputArea.getText(), privateKey);
            asymmetricOutputArea.setText(decrypted);
            showAlert(Alert.AlertType.INFORMATION, "Успех", "Текст успешно расшифрован!");
        } catch (Exception e) {
            LOGGER.severe("Ошибка расшифровки: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка расшифровки: " + e.getMessage());
        }
    }

    /**
     * Очищает все поля ввода и вывода в секции асимметричного шифрования.
     */
    @FXML
    private void clearAsymmetric() {
        asymmetricInputArea.clear();
        asymmetricOutputArea.clear();
        publicKeyArea.clear();
        privateKeyArea.clear();
        LOGGER.fine("Асимметричная секция очищена");
    }

    /**
     * Отображает диалоговое окно с сообщением.
     *
     * @param type тип оповещения (информация, ошибка, предупреждение)
     * @param title заголовок окна
     * @param message текст сообщения
     */
    private void showAlert(Alert.AlertType type, String title, String message) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(message);
        alert.showAndWait();
    }
}