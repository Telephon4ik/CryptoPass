package com.cryptopass.controllers;

import com.cryptopass.cryptography.CipherStrategy;
import com.cryptopass.cryptography.classical.AtbashCipher;
import com.cryptopass.cryptography.classical.CaesarCipher;
import com.cryptopass.cryptography.classical.ROT13Cipher;
import com.cryptopass.cryptography.classical.VernamCipher;
import com.cryptopass.cryptography.classical.VigenereCipher;
import com.cryptopass.cryptography.stream.A5_1Strategy;
import com.cryptopass.cryptography.stream.ChaCha20Strategy;
import com.cryptopass.cryptography.stream.E0Strategy;
import com.cryptopass.cryptography.stream.RC4Strategy;
import com.cryptopass.cryptography.stream.Salsa20Strategy;
import com.cryptopass.cryptography.symmetric.AESStrategy;
import com.cryptopass.cryptography.symmetric.BlowfishStrategy;
import com.cryptopass.cryptography.symmetric.DESStrategy;
import com.cryptopass.cryptography.symmetric.SerpentStrategy;
import com.cryptopass.cryptography.symmetric.TwofishStrategy;
import com.cryptopass.utils.FileUtils;
import com.cryptopass.utils.LoggerConfig;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import java.io.File;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;
import java.security.SecureRandom;

/**
 * Контроллер для текстового и файлового шифрования.
 * Предоставляет функционал шифрования и расшифрования текста и файлов
 * с использованием различных алгоритмов симметричного, потокового
 * и классического шифрования.
 * Ключи шифрования генерируются автоматически.
 */
public class TextCryptoController {

    private static final Logger LOGGER = LoggerConfig.getLogger(TextCryptoController.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    // Фиксированный ключ для современных алгоритмов
    private static final String DEFAULT_ENCRYPTION_KEY = "CryptoPass2024SecureKey!";

    @FXML private TextArea inputTextArea;
    @FXML private TextArea outputTextArea;
    @FXML private ComboBox<String> algorithmCombo;
    @FXML private Label keySizeLabel;
    @FXML private Label selectedFileLabel;

    private Map<String, CipherStrategy> strategies;
    private File selectedFile;

    /**
     * Инициализирует контроллер текстового шифрования.
     * Настраивает доступные алгоритмы и обработчики событий.
     */
    @FXML
    public void initialize() {
        LOGGER.info("Инициализация контроллера текстового и файлового шифрования");
        initializeSymmetricCiphers();
        algorithmCombo.setOnAction(e -> updateKeySize());
        updateKeySize();
        selectedFileLabel.setText("Не выбран");
    }

    /**
     * Инициализирует карту доступных алгоритмов шифрования.
     */
    private void initializeSymmetricCiphers() {
        strategies = new HashMap<>();

        // Современные алгоритмы (используют фиксированный ключ)
        strategies.put("AES-256", new AESStrategy());
        strategies.put("DES", new DESStrategy());
        strategies.put("Blowfish", new BlowfishStrategy());
        strategies.put("Twofish", new TwofishStrategy());
        strategies.put("Serpent", new SerpentStrategy());

        strategies.put("RC4", new RC4Strategy());
        strategies.put("ChaCha20", new ChaCha20Strategy());
        strategies.put("Salsa20", new Salsa20Strategy());
        strategies.put("A5/1", new A5_1Strategy());
        strategies.put("E0", new E0Strategy());

        // Классические алгоритмы
        strategies.put("Шифр Цезаря", new CaesarCipher());
        strategies.put("Шифр Виженера", new VigenereCipher());
        strategies.put("ROT13", new ROT13Cipher());
        strategies.put("Шифр Атбаш", new AtbashCipher());
        strategies.put("Шифр Вернама", new VernamCipher());

        algorithmCombo.getItems().addAll(strategies.keySet());
        algorithmCombo.setValue("AES-256");
        LOGGER.info("Загружено " + strategies.size() + " алгоритмов шифрования");
    }

    /**
     * Обновляет отображение размера ключа для выбранного алгоритма.
     */
    private void updateKeySize() {
        String selected = algorithmCombo.getValue();
        if (selected != null && strategies.containsKey(selected)) {
            int size = strategies.get(selected).getKeySize();
            if (size > 0) {
                keySizeLabel.setText("Размер ключа: " + size + " бит (автоматический)");
            } else {
                keySizeLabel.setText("Ключ не требуется");
            }
        }
    }

    /**
     * Получает эффективный ключ для выбранного алгоритма.
     *
     * @param algorithm название алгоритма
     * @return ключ для шифрования/расшифрования
     */
    private String getEffectiveKey(String algorithm) {
        String algoName = strategies.get(algorithm).getAlgorithmName();

        // Для классических шифров, которые не требуют ключа
        if (algoName.equals("Шифр Цезаря") ||
                algoName.equals("ROT13") ||
                algoName.equals("Шифр Атбаш")) {
            return "";
        }

        // Для всех остальных алгоритмов используем фиксированный ключ
        return DEFAULT_ENCRYPTION_KEY;
    }

    /**
     * Шифрует текст из поля ввода с использованием выбранного алгоритма.
     */
    @FXML
    private void encryptText() {
        String algorithm = algorithmCombo.getValue();
        LOGGER.info("Шифрование текста алгоритмом: " + algorithm);

        try {
            String key = getEffectiveKey(algorithm);
            CipherStrategy strategy = strategies.get(algorithm);
            String encrypted = strategy.encrypt(inputTextArea.getText(), key);
            outputTextArea.setText(encrypted);
            showAlert(Alert.AlertType.INFORMATION, "Успех", "Текст успешно зашифрован!");
        } catch (Exception e) {
            LOGGER.severe("Ошибка шифрования: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка шифрования: " + e.getMessage());
        }
    }

    /**
     * Расшифровывает текст из поля ввода с использованием выбранного алгоритма.
     */
    @FXML
    private void decryptText() {
        String algorithm = algorithmCombo.getValue();
        LOGGER.info("Расшифрование текста алгоритмом: " + algorithm);

        try {
            String key = getEffectiveKey(algorithm);
            CipherStrategy strategy = strategies.get(algorithm);
            String decrypted = strategy.decrypt(inputTextArea.getText(), key);
            outputTextArea.setText(decrypted);
            showAlert(Alert.AlertType.INFORMATION, "Успех", "Текст успешно расшифрован!");
        } catch (Exception e) {
            LOGGER.severe("Ошибка расшифрования: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка расшифровки: " + e.getMessage());
        }
    }

    /**
     * Импортирует текст из выбранного файла в поле ввода.
     */
    @FXML
    private void importTextFile() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Выберите текстовый файл");
        fileChooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter("Текстовые файлы", "*.txt", "*.text", "*.csv", "*.json", "*.xml")
        );
        File file = fileChooser.showOpenDialog(new Stage());
        if (file != null) {
            try {
                String content = new String(FileUtils.readFile(file.getAbsolutePath()));
                inputTextArea.setText(content);
                LOGGER.info("Импортирован файл: " + file.getName());
                showAlert(Alert.AlertType.INFORMATION, "Успех", "Файл успешно импортирован!");
            } catch (Exception e) {
                LOGGER.severe("Ошибка импорта: " + e.getMessage());
                showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка импорта файла: " + e.getMessage());
            }
        }
    }

    /**
     * Экспортирует результат шифрования/расшифрования в текстовый файл.
     */
    @FXML
    private void exportTextFile() {
        if (outputTextArea.getText().isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Нет данных для экспорта!");
            return;
        }
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Сохранить результат");
        fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Текстовые файлы", "*.txt"));
        fileChooser.setInitialFileName("encrypted_result.txt");
        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            try {
                FileUtils.writeFile(file.getAbsolutePath(), outputTextArea.getText().getBytes());
                LOGGER.info("Экспортирован файл: " + file.getName());
                showAlert(Alert.AlertType.INFORMATION, "Успех", "Файл успешно экспортирован!");
            } catch (Exception e) {
                LOGGER.severe("Ошибка экспорта: " + e.getMessage());
                showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка экспорта: " + e.getMessage());
            }
        }
    }

    /**
     * Открывает диалог выбора файла для шифрования/расшифрования.
     */
    @FXML
    private void selectFile() {
        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Выберите файл для шифрования");
        fileChooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("Все файлы", "*.*"),
                new FileChooser.ExtensionFilter("Текстовые файлы", "*.txt", "*.text"),
                new FileChooser.ExtensionFilter("Изображения", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.bmp"),
                new FileChooser.ExtensionFilter("Документы", "*.pdf", "*.doc", "*.docx", "*.xls", "*.xlsx"),
                new FileChooser.ExtensionFilter("Архивы", "*.zip", "*.rar", "*.7z")
        );
        selectedFile = fileChooser.showOpenDialog(new Stage());
        if (selectedFile != null) {
            LOGGER.info("Выбран файл: " + selectedFile.getAbsolutePath());
            selectedFileLabel.setText(selectedFile.getName());
            try {
                if (selectedFile.getName().toLowerCase().endsWith(".txt")) {
                    String content = new String(FileUtils.readFile(selectedFile.getAbsolutePath()));
                    inputTextArea.setText(content);
                } else {
                    long fileSize = FileUtils.readFile(selectedFile.getAbsolutePath()).length;
                    inputTextArea.setText("[Бинарный файл: " + selectedFile.getName() + "]\nРазмер: " + fileSize + " байт");
                }
            } catch (Exception e) {
                LOGGER.severe("Ошибка чтения файла: " + e.getMessage());
                inputTextArea.setText("[Ошибка чтения файла]");
            }
        }
    }

    /**
     * Шифрует выбранный файл с использованием указанного алгоритма.
     */
    @FXML
    private void encryptFile() {
        if (selectedFile == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Сначала выберите файл!");
            return;
        }
        String algorithm = algorithmCombo.getValue();
        LOGGER.info("Шифрование файла алгоритмом: " + algorithm);

        try {
            String key = getEffectiveKey(algorithm);
            CipherStrategy strategy = strategies.get(algorithm);
            byte[] fileData = FileUtils.readFile(selectedFile.getAbsolutePath());
            byte[] encrypted = strategy.encryptFile(fileData, key);
            String outputPath = selectedFile.getAbsolutePath() + ".encrypted";
            FileUtils.writeFile(outputPath, encrypted);
            outputTextArea.setText("✓ Файл зашифрован и сохранен как:\n" + outputPath +
                    "\n\nРазмер исходного файла: " + fileData.length + " байт\n" +
                    "Размер зашифрованного файла: " + encrypted.length + " байт");
            showAlert(Alert.AlertType.INFORMATION, "Успех", "Файл успешно зашифрован!");
        } catch (Exception e) {
            LOGGER.severe("Ошибка шифрования файла: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка шифрования файла: " + e.getMessage());
        }
    }

    /**
     * Расшифровывает выбранный файл с использованием указанного алгоритма.
     */
    @FXML
    private void decryptFile() {
        if (selectedFile == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Сначала выберите файл!");
            return;
        }
        String algorithm = algorithmCombo.getValue();
        LOGGER.info("Расшифрование файла алгоритмом: " + algorithm);

        try {
            String key = getEffectiveKey(algorithm);
            CipherStrategy strategy = strategies.get(algorithm);
            byte[] fileData = FileUtils.readFile(selectedFile.getAbsolutePath());
            byte[] decrypted = strategy.decryptFile(fileData, key);

            // Определяем выходной путь
            String outputPath;
            if (selectedFile.getAbsolutePath().endsWith(".encrypted")) {
                outputPath = selectedFile.getAbsolutePath().substring(0, selectedFile.getAbsolutePath().lastIndexOf(".encrypted")) + ".decrypted";
            } else {
                outputPath = selectedFile.getAbsolutePath() + ".decrypted";
            }

            FileUtils.writeFile(outputPath, decrypted);
            outputTextArea.setText("✓ Файл расшифрован и сохранен как:\n" + outputPath +
                    "\n\nРазмер исходного файла: " + fileData.length + " байт\n" +
                    "Размер расшифрованного файла: " + decrypted.length + " байт");
            showAlert(Alert.AlertType.INFORMATION, "Успех", "Файл успешно расшифрован!");
        } catch (Exception e) {
            LOGGER.severe("Ошибка расшифровки файла: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка расшифровки файла: " + e.getMessage());
        }
    }

    /**
     * Очищает выбранный файл.
     */
    @FXML
    private void clearFile() {
        selectedFile = null;
        selectedFileLabel.setText("Не выбран");
        LOGGER.fine("Файловое состояние очищено");
    }

    /**
     * Очищает текстовые поля ввода и вывода.
     */
    @FXML
    private void clearText() {
        inputTextArea.clear();
        outputTextArea.clear();
        LOGGER.fine("Текстовая секция очищена");
    }

    /**
     * Копирует результат из поля вывода в буфер обмена.
     */
    @FXML
    private void copyResultToClipboard() {
        if (outputTextArea.getText() == null || outputTextArea.getText().isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Нет данных для копирования!");
            return;
        }

        Clipboard clipboard = Clipboard.getSystemClipboard();
        ClipboardContent content = new ClipboardContent();
        content.putString(outputTextArea.getText());
        clipboard.setContent(content);

        showAlert(Alert.AlertType.INFORMATION, "Успех", "Результат скопирован в буфер обмена!");
        LOGGER.info("Результат скопирован в буфер обмена");
    }

    /**
     * Отображает диалоговое окно с сообщением.
     *
     * @param type тип оповещения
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