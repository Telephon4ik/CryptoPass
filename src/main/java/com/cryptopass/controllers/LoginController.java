package com.cryptopass.controllers;

import com.cryptopass.db.PasswordDatabase;
import com.cryptopass.utils.LoggerConfig;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.stage.Stage;

import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Контроллер диалога входа в приложение.
 * Обрабатывает аутентификацию пользователя, создание нового пользователя
 * и вход в гостевом режиме.
 */
public class LoginController {

    private static final Logger LOGGER = LoggerConfig.getLogger(LoginController.class);

    @FXML private TextField nicknameField;
    @FXML private PasswordField masterPasswordField;
    @FXML private Label errorLabel;

    private LoginCallback callback;
    private String guestNickname;
    private Stage dialogStage;

    /**
     * Интерфейс обратного вызова для уведомления о результате входа.
     */
    public interface LoginCallback {
        /**
         * Вызывается при успешной аутентификации.
         *
         * @param nickname никнейм пользователя
         * @param masterPassword мастер-пароль пользователя
         */
        void onLoginSuccess(String nickname, String masterPassword);

        /**
         * Вызывается при входе в гостевом режиме.
         *
         * @param nickname сгенерированный гостевой никнейм
         */
        void onGuestMode(String nickname);
    }

    /**
     * Устанавливает колбэк для обработки результатов входа.
     *
     * @param callback экземпляр LoginCallback
     */
    public void setCallback(LoginCallback callback) {
        this.callback = callback;
    }

    /**
     * Устанавливает ссылку на диалоговое окно для его закрытия.
     *
     * @param stage диалоговое окно
     */
    public void setDialogStage(Stage stage) {
        this.dialogStage = stage;
    }

    /**
     * Инициализирует контроллер: генерирует гостевой никнейм и настраивает обработчики клавиш.
     */
    @FXML
    private void initialize() {
        guestNickname = "Guest_" + System.currentTimeMillis() % 10000;

        masterPasswordField.setOnAction(event -> handleLogin());
        nicknameField.setOnAction(event -> masterPasswordField.requestFocus());

        LOGGER.info("LoginController инициализирован");
    }

    /**
     * Обрабатывает попытку входа в систему.
     * Если пользователь не существует - создаётся новый аккаунт.
     */
    @FXML
    private void handleLogin() {
        String nickname = nicknameField.getText().trim();
        String masterPassword = masterPasswordField.getText();

        clearError();

        if (nickname.isEmpty()) {
            showError("Введите имя пользователя");
            return;
        }

        if (nickname.length() > 50) {
            showError("Никнейм не может быть длиннее 50 символов");
            return;
        }

        if (masterPassword.isEmpty()) {
            showError("Введите мастер-код");
            return;
        }

        if (masterPassword.length() < 4) {
            showError("Мастер-код должен содержать минимум 4 символа");
            return;
        }

        try {
            PasswordDatabase db = PasswordDatabase.getInstance();

            if (!db.userExists(nickname)) {
                if (!isPasswordStrongEnough(masterPassword)) {
                    showError("Мастер-код должен содержать хотя бы одну цифру, одну заглавную букву и быть длиннее 6 символов");
                    return;
                }

                db.initUser(nickname, masterPassword);
                db.setCurrentMasterPassword(masterPassword);
                LOGGER.info("Создан новый пользователь: " + nickname);

                if (callback != null) {
                    callback.onLoginSuccess(nickname, masterPassword);
                }
                closeDialog();
            } else {
                if (db.verifyMasterPassword(nickname, masterPassword)) {
                    db.loadUser(nickname, masterPassword);
                    db.setCurrentMasterPassword(masterPassword);
                    LOGGER.info("Успешный вход пользователя: " + nickname);

                    if (callback != null) {
                        callback.onLoginSuccess(nickname, masterPassword);
                    }
                    closeDialog();
                } else {
                    showError("Неверный мастер-код");
                    LOGGER.warning("Неудачная попытка входа для пользователя: " + nickname);
                }
            }
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка входа: " + e.getMessage(), e);
            showError("Ошибка входа: " + e.getMessage());
        }
    }

    /**
     * Активирует гостевой режим.
     */
    @FXML
    private void handleGuest() {
        String nickname = guestNickname;
        LOGGER.info("Гостевой режим активирован, никнейм: " + nickname);

        if (callback != null) {
            callback.onGuestMode(nickname);
        }
        closeDialog();
    }

    /**
     * Проверяет сложность мастер-пароля.
     *
     * @param password пароль для проверки
     * @return true если пароль достаточно сложный, иначе false
     */
    private boolean isPasswordStrongEnough(String password) {
        if (password.length() < 6) {
            return false;
        }
        boolean hasDigit = password.matches(".*\\d.*");
        boolean hasUpper = password.matches(".*[A-ZА-Я].*");
        boolean hasLower = password.matches(".*[a-zа-я].*");

        return hasDigit && (hasUpper || hasLower);
    }

    /**
     * Отображает сообщение об ошибке и подсвечивает соответствующее поле.
     *
     * @param message текст ошибки
     */
    private void showError(String message) {
        errorLabel.setText(message);
        errorLabel.setVisible(true);
        errorLabel.setManaged(true);

        if (message.contains("никнейм")) {
            nicknameField.setStyle("-fx-border-color: #ef4444;");
        } else if (message.contains("мастер-код") || message.contains("Мастер-код")) {
            masterPasswordField.setStyle("-fx-border-color: #ef4444;");
        }
    }

    /**
     * Очищает сообщение об ошибке и убирает подсветку полей.
     */
    private void clearError() {
        errorLabel.setVisible(false);
        errorLabel.setManaged(false);
        errorLabel.setText("");

        nicknameField.setStyle("");
        masterPasswordField.setStyle("");
    }

    /**
     * Закрывает диалоговое окно входа.
     */
    private void closeDialog() {
        if (dialogStage != null) {
            dialogStage.close();
        } else {
            try {
                Stage stage = (Stage) nicknameField.getScene().getWindow();
                if (stage != null) {
                    stage.close();
                }
            } catch (Exception e) {
                LOGGER.warning("Не удалось закрыть диалог: " + e.getMessage());
            }
        }
    }

    /**
     * Статический метод для отображения диалога входа.
     *
     * @param owner родительское окно
     * @return true если вход выполнен, false если выбран гостевой режим
     */
    public static boolean showLoginDialog(Stage owner) {
        try {
            FXMLLoader loader = new FXMLLoader(LoginController.class.getResource("/fxml/login_dialog.fxml"));
            DialogPane dialogPane = loader.load();

            LoginController controller = loader.getController();
            Dialog<ButtonType> dialog = new Dialog<>();
            dialog.setDialogPane(dialogPane);
            dialog.setTitle("Вход в CryptoPass");
            dialog.initOwner(owner);

            final boolean[] success = {false};

            controller.setCallback(new LoginCallback() {
                @Override
                public void onLoginSuccess(String nickname, String masterPassword) {
                    success[0] = true;
                    dialog.setResult(ButtonType.OK);
                }

                @Override
                public void onGuestMode(String nickname) {
                    success[0] = false;
                    dialog.setResult(ButtonType.CANCEL);
                }
            });

            dialog.showAndWait();
            return success[0];

        } catch (Exception e) {
            LoggerConfig.getLogger(LoginController.class).log(Level.SEVERE,
                    "Ошибка открытия диалога входа: " + e.getMessage(), e);
            return false;
        }
    }
}