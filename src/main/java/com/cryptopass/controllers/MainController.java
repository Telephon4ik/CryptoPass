package com.cryptopass.controllers;

import com.cryptopass.db.PasswordDatabase;
import com.cryptopass.utils.LoggerConfig;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;

import java.util.Objects;
import java.util.logging.Logger;

/**
 * Главный контроллер приложения.
 * Управляет основной вкладкой (TabPane), отображением статуса пользователя
 * и переключением между разделами (шифрование, менеджер паролей).
 */
public class MainController {

    private static final Logger LOGGER = LoggerConfig.getLogger(MainController.class);

    @FXML public TabPane tabPane;
    @FXML public Label userStatusLabel;
    @FXML public ImageView userStatusIcon;

    private PasswordManagerController passwordManagerController;

    /**
     * Инициализирует главный контроллер.
     * Настраивает отображение статуса пользователя и обработчик переключения вкладок.
     */
    @FXML
    public void initialize() {
        LOGGER.info("Инициализация MainController (главный контроллер)");

        updateUserStatus();

        tabPane.getSelectionModel().selectedItemProperty().addListener((obs, oldTab, newTab) -> {
            LOGGER.info("Выбрана вкладка: " + newTab.getText());

            if (newTab.getText().equals("Менеджер паролей")) {
                javafx.application.Platform.runLater(() -> {
                    if (passwordManagerController == null) {
                        passwordManagerController = findControllerInParent(newTab.getContent());
                        if (passwordManagerController != null) {
                            LOGGER.info("PasswordManagerController найден");
                            passwordManagerController.onTabSelected();
                        } else {
                            LOGGER.warning("PasswordManagerController не найден, пробуем еще раз...");
                            javafx.application.Platform.runLater(() -> {
                                passwordManagerController = findControllerInParent(newTab.getContent());
                                if (passwordManagerController != null) {
                                    LOGGER.info("PasswordManagerController найден со второй попытки");
                                    passwordManagerController.onTabSelected();
                                } else {
                                    LOGGER.severe("PasswordManagerController не найден!");
                                }
                            });
                        }
                    } else {
                        passwordManagerController.onTabSelected();
                    }
                });
            }
        });
    }

    /**
     * Обновляет отображение статуса пользователя (авторизован/гость/не авторизован).
     */
    public void updateUserStatus() {
        if (userStatusLabel == null || userStatusIcon == null) return;

        PasswordDatabase db = PasswordDatabase.getInstance();

        javafx.application.Platform.runLater(() -> {
            if (db.isGuestMode()) {
                userStatusLabel.setText("Гостевой режим");
                userStatusLabel.setStyle("-fx-text-fill: #f59e0b; -fx-font-size: 12px;");
                setIcon("/icons/eye/password16.png");
            } else if (db.getCurrentUser() != null && !db.getCurrentUser().isEmpty()) {
                userStatusLabel.setText(db.getCurrentUser());
                userStatusLabel.setStyle("-fx-text-fill: #10b981; -fx-font-size: 12px;");
                setIcon("/icons/unlock/unlock16.png");
            } else {
                userStatusLabel.setText("Не авторизован");
                userStatusLabel.setStyle("-fx-text-fill: #ef4444; -fx-font-size: 12px;");
                setIcon("/icons/lock/lock16.png");
            }
        });
    }

    /**
     * Устанавливает иконку статуса пользователя.
     *
     * @param path путь к ресурсу иконки
     */
    private void setIcon(String path) {
        try {
            Image icon = new Image(Objects.requireNonNull(getClass().getResourceAsStream(path)));
            userStatusIcon.setImage(icon);
        } catch (Exception e) {
            LOGGER.warning("Не удалось загрузить иконку: " + path);
        }
    }

    /**
     * Рекурсивно ищет контроллер PasswordManagerController в дереве узлов.
     *
     * @param node узел, с которого начинается поиск
     * @return найденный контроллер или null
     */
    private PasswordManagerController findControllerInParent(Node node) {
        if (node == null) return null;

        try {
            Object controller = node.getProperties().get("javafx.fxml.controller");
            if (controller instanceof PasswordManagerController pmc) {
                return pmc;
            }

            Node current = node;
            while (current != null) {
                controller = current.getProperties().get("javafx.fxml.controller");
                if (controller instanceof PasswordManagerController pmc) {
                    return pmc;
                }
                current = current.getParent();
            }

            if (node instanceof Parent parent) {
                for (Node child : parent.getChildrenUnmodifiable()) {
                    PasswordManagerController result = findControllerInParent(child);
                    if (result != null) {
                        return result;
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.warning("Ошибка при поиске контроллера: " + e.getMessage());
        }

        return null;
    }
}