package com.cryptopass.controllers;

import com.cryptopass.utils.LoggerConfig;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import javafx.embed.swing.SwingFXUtils;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Stage;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.EnumMap;
import java.util.Map;
import java.util.logging.Logger;

/**
 * Контроллер для генерации QR-кодов.
 * Позволяет генерировать QR-коды из текста, URL или любых данных,
 * настраивать размер и кодировку, сохранять в файл и копировать в буфер обмена.
 */
public class QRCodeController {

    private static final Logger LOGGER = LoggerConfig.getLogger(QRCodeController.class);

    @FXML private TextArea qrInputTextArea;
    @FXML private ImageView qrCodeImageView;
    @FXML private Label qrStatusLabel;
    @FXML private ComboBox<String> qrSizeCombo;
    @FXML private ComboBox<String> qrEncodingCombo;
    @FXML private VBox qrPreviewBox;

    private static final Map<String, String> ENCODING_MAP = Map.of(
            "UTF-8", "UTF-8",
            "ISO-8859-1", "ISO-8859-1",
            "Windows-1251", "windows-1251"
    );

    /**
     * Инициализирует контроллер QR-кодов.
     * Настраивает доступные размеры и кодировки QR-кода.
     */
    @FXML
    public void initialize() {
        LOGGER.info("Инициализация контроллера QR-кодов");

        qrSizeCombo.getItems().addAll("150x150", "200x200", "300x300", "400x400", "500x500", "600x600");
        qrSizeCombo.setValue("300x300");

        qrEncodingCombo.getItems().addAll("UTF-8", "ISO-8859-1", "Windows-1251");
        qrEncodingCombo.setValue("UTF-8");

        qrPreviewBox.setVisible(false);
    }

    /**
     * Генерирует QR-код на основе текста из поля ввода.
     */
    @FXML
    private void generateQRCode() {
        String text = qrInputTextArea.getText().trim();

        if (text.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Введите текст или URL для генерации QR-кода");
            return;
        }

        generateQRCodeFromText(text, "поле ввода");
    }

    /**
     * Сохраняет сгенерированный QR-код в файл.
     */
    @FXML
    private void saveQRCode() {
        if (qrCodeImageView.getImage() == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Сначала сгенерируйте QR-код!");
            return;
        }

        FileChooser fileChooser = new FileChooser();
        fileChooser.setTitle("Сохранить QR-код");
        fileChooser.getExtensionFilters().addAll(
                new FileChooser.ExtensionFilter("PNG изображение", "*.png"),
                new FileChooser.ExtensionFilter("JPEG изображение", "*.jpg", "*.jpeg"),
                new FileChooser.ExtensionFilter("BMP изображение", "*.bmp")
        );
        fileChooser.setInitialFileName("qrcode.png");

        File file = fileChooser.showSaveDialog(new Stage());
        if (file != null) {
            try {
                BufferedImage bufferedImage = SwingFXUtils.fromFXImage(qrCodeImageView.getImage(), null);
                String format = file.getName().substring(file.getName().lastIndexOf(".") + 1);
                ImageIO.write(bufferedImage, format, file);
                LOGGER.info("QR-код сохранён: " + file.getAbsolutePath());
                showAlert(Alert.AlertType.INFORMATION, "Успех", "QR-код сохранён:\n" + file.getName());
                qrStatusLabel.setText("✓ QR-код сохранён: " + file.getName());
                qrStatusLabel.setStyle("-fx-text-fill: #10b981;");
            } catch (Exception e) {
                LOGGER.severe("Ошибка сохранения: " + e.getMessage());
                showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось сохранить: " + e.getMessage());
            }
        }
    }

    /**
     * Копирует QR-код в буфер обмена как изображение.
     */
    @FXML
    private void copyQRCodeToClipboard() {
        if (qrCodeImageView.getImage() == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Сначала сгенерируйте QR-код!");
            return;
        }

        try {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            ClipboardContent content = new ClipboardContent();
            content.putImage(qrCodeImageView.getImage());
            clipboard.setContent(content);

            qrStatusLabel.setText("✓ QR-код скопирован в буфер обмена");
            qrStatusLabel.setStyle("-fx-text-fill: #10b981;");
            LOGGER.info("QR-код скопирован в буфер обмена");

            new Thread(() -> {
                try {
                    Thread.sleep(3000);
                    javafx.application.Platform.runLater(() -> {
                        if (qrStatusLabel.getText().contains("скопирован")) {
                            qrStatusLabel.setText("");
                        }
                    });
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }).start();

        } catch (Exception e) {
            LOGGER.severe("Ошибка копирования: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось скопировать: " + e.getMessage());
        }
    }

    /**
     * Очищает все поля и сбрасывает сгенерированный QR-код.
     */
    @FXML
    private void clearQRCode() {
        qrInputTextArea.clear();
        qrCodeImageView.setImage(null);
        qrPreviewBox.setVisible(false);
        qrStatusLabel.setText("");
        LOGGER.fine("QR-секция очищена");
    }

    /**
     * Генерирует QR-код из текста, скопированного в буфер обмена.
     */
    @FXML
    private void generateFromClipboard() {
        Clipboard clipboard = Clipboard.getSystemClipboard();
        if (clipboard.hasString()) {
            String text = clipboard.getString();
            qrInputTextArea.setText(text);
            generateQRCodeFromText(text, "буфер обмена");
            LOGGER.info("Текст из буфера обмена вставлен в QR-генератор");
        } else {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Буфер обмена не содержит текста!");
        }
    }

    /**
     * Основной метод генерации QR-кода.
     *
     * @param text текст для кодирования
     * @param source источник текста (для отображения в статусе)
     */
    private void generateQRCodeFromText(String text, String source) {
        if (text == null || text.trim().isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Нет текста для генерации QR-кода");
            return;
        }

        if (text.length() > 3000) {
            Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
            confirm.setTitle("Подтверждение");
            confirm.setHeaderText(null);
            confirm.setContentText("Текст слишком длинный (" + text.length() + " символов).\n" +
                    "QR-код может получиться слишком плотным и плохо читаться.\n\n" +
                    "Продолжить генерацию?");
            if (confirm.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                return;
            }
        }

        LOGGER.info("Генерация QR-кода для текста длиной " + text.length() + " символов (источник: " + source + ")");

        try {
            int size = Integer.parseInt(qrSizeCombo.getValue().split("x")[0]);
            String encoding = ENCODING_MAP.get(qrEncodingCombo.getValue());

            Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
            hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
            hints.put(EncodeHintType.CHARACTER_SET, encoding);
            hints.put(EncodeHintType.MARGIN, 2);

            QRCodeWriter qrCodeWriter = new QRCodeWriter();
            BitMatrix bitMatrix = qrCodeWriter.encode(text, BarcodeFormat.QR_CODE, size, size, hints);

            BufferedImage bufferedImage = MatrixToImageWriter.toBufferedImage(bitMatrix);
            Image qrImage = SwingFXUtils.toFXImage(bufferedImage, null);

            qrCodeImageView.setImage(qrImage);
            qrPreviewBox.setVisible(true);

            String stats = String.format("""
                            ✓ QR-код сгенерирован
                            • Размер: %dx%d пикселей
                            • Кодировка: %s
                            • Данных: %d символов
                            • Источник: %s""",
                    size, size,
                    encoding,
                    text.length(),
                    source);
            qrStatusLabel.setText(stats);
            qrStatusLabel.setStyle("-fx-text-fill: #10b981;");

            LOGGER.info("QR-код успешно сгенерирован");

        } catch (WriterException e) {
            LOGGER.severe("Ошибка генерации QR-кода: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка",
                    "Не удалось сгенерировать QR-код:\n" + e.getMessage());
            qrStatusLabel.setText("✗ Ошибка генерации: " + e.getMessage());
            qrStatusLabel.setStyle("-fx-text-fill: #ef4444;");
        } catch (Exception e) {
            LOGGER.severe("Непредвиденная ошибка: " + e.getMessage());
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка: " + e.getMessage());
            qrStatusLabel.setText("✗ Ошибка: " + e.getMessage());
            qrStatusLabel.setStyle("-fx-text-fill: #ef4444;");
        }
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