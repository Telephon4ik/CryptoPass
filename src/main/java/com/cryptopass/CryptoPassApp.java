package com.cryptopass;

import com.cryptopass.controllers.LoginController;
import com.cryptopass.controllers.MainController;
import com.cryptopass.db.PasswordDatabase;
import com.cryptopass.utils.LoggerConfig;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Rectangle2D;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.image.Image;
import javafx.stage.Modality;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.stage.StageStyle;

import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Главный класс приложения CryptoPass.
 * Отвечает за запуск JavaFX-приложения, инициализацию главного окна,
 * управление аутентификацией пользователя и переключением между вкладками.
 */
public class CryptoPassApp extends Application {

    private static final Logger LOGGER = LoggerConfig.getLogger(CryptoPassApp.class);
    private Stage primaryStage;
    private TabPane mainTabPane;
    private MainController mainController;
    private String currentMasterPassword;

    static {
        System.out.println("Статический блок CryptoPassApp выполнен");
    }

    /**
     * Точка входа в JavaFX-приложение.
     * Загружает главный FXML-файл, настраивает окно и отображает диалог входа.
     *
     * @param primaryStage основная сцена приложения
     * @throws Exception если происходит ошибка при загрузке FXML или инициализации
     */
    @Override
    public void start(Stage primaryStage) throws Exception {
        System.out.println("Метод start() вызван");
        this.primaryStage = primaryStage;
        LOGGER.info("Запуск CryptoPass приложения...");
        System.out.println("Лог запуска записан");

        try {
            System.out.println("Загрузка FXML...");
            FXMLLoader loader = new FXMLLoader(Objects.requireNonNull(getClass().getResource("/fxml/main.fxml")));
            Parent root = loader.load();

            mainController = loader.getController();
            mainTabPane = (TabPane) root.lookup("#tabPane");

            System.out.println("FXML загружен успешно");

            Scene scene = new Scene(root);
            scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/styles.css")).toExternalForm());

            Rectangle2D screenBounds = Screen.getPrimary().getVisualBounds();

            LOGGER.info(String.format("Размер экрана: %.0fx%.0f",
                    screenBounds.getWidth(), screenBounds.getHeight()));

            primaryStage.setTitle("CryptoPass - Криптографическое приложение");

            setupIcons(primaryStage);

            primaryStage.setScene(scene);
            primaryStage.setMaximized(true);

            primaryStage.setOnCloseRequest(event -> {
                event.consume();
                shutdown();
            });

            primaryStage.show();

            showLoginDialog();

            LOGGER.info(String.format("Приложение успешно запущено: размер окна %.0fx%.0f",
                    primaryStage.getWidth(), primaryStage.getHeight()));
        } catch (Exception e) {
            System.err.println("Ошибка: " + e.getMessage());
            e.printStackTrace();
            LOGGER.log(Level.SEVERE, "Ошибка при запуске приложения: " + e.getMessage(), e);
            throw e;
        }
    }

    /**
     * Загружает набор иконок для окна приложения.
     *
     * @param stage окно, для которого устанавливаются иконки
     */
    private void setupIcons(Stage stage) {
        try {
            stage.getIcons().addAll(
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon24.png"))),
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon32.png"))),
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon48.png"))),
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon64.png"))),
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon128.png"))),
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon256.png"))),
                    new Image(Objects.requireNonNull(getClass().getResourceAsStream("/icons/app/icon512.png")))
            );
            LOGGER.info("Иконка приложения успешно загружена");
            System.out.println("Иконка приложения загружена");
        } catch (Exception e) {
            LOGGER.warning("Не удалось загрузить иконку приложения: " + e.getMessage());
            System.err.println("Предупреждение: не удалось загрузить иконку - " + e.getMessage());
        }
    }

    /**
     * Отображает модальный диалог входа в приложение.
     * После успешной аутентификации или входа в гостевом режиме закрывает диалог.
     */
    private void showLoginDialog() {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("/fxml/login_dialog.fxml"));
            DialogPane dialogPane = loader.load();

            LoginController controller = loader.getController();

            Stage dialogStage = new Stage();
            dialogStage.initModality(Modality.APPLICATION_MODAL);
            dialogStage.initOwner(primaryStage);
            dialogStage.setTitle("Вход в CryptoPass");
            dialogStage.initStyle(StageStyle.UNDECORATED);

            Scene scene = new Scene(dialogPane);
            scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/styles.css")).toExternalForm());
            dialogStage.setScene(scene);

            controller.setDialogStage(dialogStage);

            final boolean[] authenticated = {false};

            controller.setCallback(new LoginController.LoginCallback() {
                @Override
                public void onLoginSuccess(String nickname, String masterPassword) {
                    authenticated[0] = true;
                    currentMasterPassword = masterPassword;
                    PasswordDatabase.getInstance().setGuestMode(false);
                    LOGGER.info("Пользователь " + nickname + " успешно авторизован");
                    dialogStage.close();

                    if (mainController != null) {
                        mainController.updateUserStatus();
                    }
                }

                @Override
                public void onGuestMode(String nickname) {
                    authenticated[0] = true;
                    currentMasterPassword = null;
                    PasswordDatabase.getInstance().setGuestMode(true);
                    LOGGER.info("Гостевой режим активирован");
                    dialogStage.close();

                    if (mainController != null) {
                        mainController.updateUserStatus();
                    }

                    Alert alert = getAlert();
                    alert.showAndWait();
                }

                private static Alert getAlert() {
                    Alert alert = new Alert(Alert.AlertType.INFORMATION);
                    alert.setTitle("Гостевой режим");
                    alert.setHeaderText(null);
                    alert.setContentText("""
                            Вы вошли в гостевой режим.
                            
                            Доступно:
                            • Все функции шифрования
                            
                            Недоступно:
                            • Менеджер паролей (требуется авторизация)
                            • Сохранение и управление паролями""");
                    return alert;
                }
            });

            dialogStage.showAndWait();

            if (!authenticated[0]) {
                LOGGER.info("Диалог входа закрыт без выбора, завершение приложения");
                shutdown();
            }

        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка при отображении диалога входа: " + e.getMessage(), e);
            shutdown();
        }
    }

    /**
     * Переключает главную вкладку приложения на вкладку шифрования.
     */
    public void switchToEncryptionTab() {
        if (mainTabPane != null) {
            for (Tab tab : mainTabPane.getTabs()) {
                if (tab.getText().equals("Шифрование")) {
                    Platform.runLater(() -> tab.getTabPane().getSelectionModel().select(tab));
                    LOGGER.info("Переключено на вкладку Шифрование");
                    break;
                }
            }
        }
    }

    /**
     * Запрашивает аутентификацию пользователя для доступа к менеджеру паролей.
     *
     * @param owner родительское окно для диалога аутентификации
     * @return true если аутентификация успешна, false в противном случае
     */
    public static boolean requestAuthentication(Stage owner) {
        try {
            FXMLLoader loader = new FXMLLoader(CryptoPassApp.class.getResource("/fxml/login_dialog.fxml"));
            DialogPane dialogPane = loader.load();

            LoginController controller = loader.getController();

            Stage dialogStage = new Stage();
            dialogStage.initModality(Modality.APPLICATION_MODAL);
            dialogStage.initOwner(owner);
            dialogStage.setTitle("Вход в менеджер паролей");
            dialogStage.initStyle(StageStyle.UNDECORATED);

            Scene scene = new Scene(dialogPane);
            scene.getStylesheets().add(Objects.requireNonNull(CryptoPassApp.class.getResource("/styles/styles.css")).toExternalForm());
            dialogStage.setScene(scene);

            controller.setDialogStage(dialogStage);

            final boolean[] success = {false};

            controller.setCallback(new LoginController.LoginCallback() {
                @Override
                public void onLoginSuccess(String nickname, String masterPassword) {
                    success[0] = true;
                    PasswordDatabase db = PasswordDatabase.getInstance();
                    db.setGuestMode(false);
                    db.setCurrentMasterPassword(masterPassword);
                    dialogStage.close();
                }

                @Override
                public void onGuestMode(String nickname) {
                    Alert alert = new Alert(Alert.AlertType.WARNING);
                    alert.setTitle("Доступ запрещен");
                    alert.setHeaderText(null);
                    alert.setContentText("Менеджер паролей недоступен в гостевом режиме.\nПожалуйста, авторизуйтесь.");
                    alert.showAndWait();
                    dialogStage.close();
                }
            });

            dialogStage.showAndWait();
            return success[0];

        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка аутентификации: " + e.getMessage(), e);
            return false;
        }
    }

    /**
     * Запрашивает аутентификацию пользователя и возвращает мастер-пароль.
     *
     * @param owner родительское окно для диалога аутентификации
     * @return мастер-пароль пользователя или null при ошибке/отмене
     */
    public static String requestAuthenticationWithPassword(Stage owner) {
        try {
            FXMLLoader loader = new FXMLLoader(CryptoPassApp.class.getResource("/fxml/login_dialog.fxml"));
            DialogPane dialogPane = loader.load();

            LoginController controller = loader.getController();

            Stage dialogStage = new Stage();
            dialogStage.initModality(Modality.APPLICATION_MODAL);
            dialogStage.initOwner(owner);
            dialogStage.setTitle("Вход в менеджер паролей");
            dialogStage.initStyle(StageStyle.UNDECORATED);

            Scene scene = new Scene(dialogPane);
            scene.getStylesheets().add(Objects.requireNonNull(CryptoPassApp.class.getResource("/styles/styles.css")).toExternalForm());
            dialogStage.setScene(scene);

            controller.setDialogStage(dialogStage);

            final String[] masterPassword = {null};

            controller.setCallback(new LoginController.LoginCallback() {
                @Override
                public void onLoginSuccess(String nickname, String password) {
                    masterPassword[0] = password;
                    PasswordDatabase db = PasswordDatabase.getInstance();
                    db.setGuestMode(false);
                    db.setCurrentMasterPassword(password);
                    dialogStage.close();
                }

                @Override
                public void onGuestMode(String nickname) {
                    Alert alert = new Alert(Alert.AlertType.WARNING);
                    alert.setTitle("Доступ запрещен");
                    alert.setHeaderText(null);
                    alert.setContentText("Менеджер паролей недоступен в гостевом режиме.\nПожалуйста, авторизуйтесь.");
                    alert.showAndWait();
                    dialogStage.close();
                }
            });

            dialogStage.showAndWait();
            return masterPassword[0];

        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка аутентификации: " + e.getMessage(), e);
            return null;
        }
    }

    /**
     * Выполняет корректное завершение работы приложения:
     * закрывает соединение с базой данных и завершает JavaFX-платформу.
     */
    private void shutdown() {
        LOGGER.info("Завершение работы CryptoPass приложения...");
        PasswordDatabase.getInstance().close();
        Platform.exit();
        System.exit(0);
    }

    /**
     * Вызывается при остановке приложения.
     *
     * @throws Exception если происходит ошибка при остановке
     */
    @Override
    public void stop() throws Exception {
        shutdown();
        LoggerConfig.shutdown();
        super.stop();
    }

    /**
     * Главный метод, запускающий JavaFX-приложение.
     *
     * @param args аргументы командной строки
     */
    public static void main(String[] args) {
        System.out.println("Метод main() вызван");
        launch(args);
    }
}