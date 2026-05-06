package com.cryptopass.controllers;

import com.cryptopass.CryptoPassApp;
import com.cryptopass.db.PasswordDatabase;
import com.cryptopass.models.PasswordEntry;
import com.cryptopass.password.PasswordGenerator;
import com.cryptopass.password.PasswordStrengthChecker;
import com.cryptopass.utils.LoggerConfig;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.Slider;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Контроллер менеджера паролей.
 * Предоставляет функционал для управления сохранёнными паролями:
 * добавление, редактирование, удаление, поиск, генерация паролей,
 * копирование в буфер обмена с автоматической очисткой.
 */
public class PasswordManagerController {

    private static final Logger LOGGER = LoggerConfig.getLogger(PasswordManagerController.class);
    private static final ExecutorService backgroundExecutor = Executors.newSingleThreadExecutor();

    private static final int MAX_SERVICE_NAME_LENGTH = 100;
    private static final int MAX_USERNAME_LENGTH = 200;
    private static final int MAX_NOTES_LENGTH = 1000;
    private static final int MAX_PASSWORD_LENGTH = 256;
    private static final int CLIPBOARD_CLEAR_DELAY_SECONDS = 30;

    @FXML private TextField serviceNameField;
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private PasswordField confirmPasswordField;
    @FXML private TextArea notesArea;
    @FXML private TableView<PasswordEntry> passwordsTable;
    @FXML private TableColumn<PasswordEntry, String> serviceColumn;
    @FXML private TableColumn<PasswordEntry, String> usernameColumn;
    @FXML private TableColumn<PasswordEntry, String> notesColumn;
    @FXML private TableColumn<PasswordEntry, String> dateColumn;
    @FXML private Label statusLabel;
    @FXML private TextField searchField;
    @FXML private VBox mainContent;
    @FXML private Slider genLengthSlider;
    @FXML private Label genLengthLabel;
    @FXML private CheckBox genLowerCheck;
    @FXML private CheckBox genUpperCheck;
    @FXML private CheckBox genDigitsCheck;
    @FXML private CheckBox genSpecialCheck;
    @FXML private CheckBox genAvoidAmbiguousCheck;
    @FXML private TextField generatedPasswordField;
    @FXML private Label genStrengthLabel;
    @FXML private TabPane passwordTabPane;

    private PasswordDatabase db;
    private PasswordGenerator passwordGenerator;
    private PasswordStrengthChecker strengthChecker;
    private ObservableList<PasswordEntry> passwordsList;
    private PasswordEntry currentEditingEntry;
    private Clipboard clipboard;
    private Thread clipboardClearThread;
    private boolean isInitialized = false;
    private String currentMasterPassword;

    /**
     * Инициализирует контроллер менеджера паролей.
     * Настраивает генератор паролей и блокирует форму до авторизации.
     */
    @FXML
    public void initialize() {
        LOGGER.info("Инициализация менеджера паролей");

        clipboard = Clipboard.getSystemClipboard();

        if (mainContent != null) {
            mainContent.setUserData(this);
        }

        passwordGenerator = new PasswordGenerator();
        strengthChecker = new PasswordStrengthChecker();

        setupPasswordGenerator();

        statusLabel.setText("Требуется авторизация");
        statusLabel.setStyle("-fx-text-fill: #f59e0b;");

        disableForm(true);
    }

    /**
     * Устанавливает мастер-пароль из экземпляра базы данных.
     */
    private void setMasterPasswordFromDatabase() {
        PasswordDatabase dbInstance = PasswordDatabase.getInstance();
        String masterPwd = dbInstance.getCurrentMasterPassword();
        if (masterPwd != null && !masterPwd.isEmpty()) {
            this.currentMasterPassword = masterPwd;
            LOGGER.info("Мастер-пароль установлен из базы данных");
        }
    }

    /**
     * Вызывается при выборе вкладки менеджера паролей.
     * Проверяет аутентификацию и инициализирует базу данных при успехе.
     */
    public void onTabSelected() {
        LOGGER.info("onTabSelected() вызван");

        PasswordDatabase dbInstance = PasswordDatabase.getInstance();

        if (isInitialized && db != null && dbInstance.isCryptoKeySet() && !dbInstance.isGuestMode()) {
            LOGGER.info("Уже авторизованы, обновляем данные");
            setMasterPasswordFromDatabase();
            refreshData();
            return;
        }

        LOGGER.info("Проверка аутентификации...");
        if (checkAuthentication()) {
            LOGGER.info("Аутентификация успешна, инициализируем БД");
            setMasterPasswordFromDatabase();
            initializeDatabase();
            disableForm(false);
            isInitialized = true;
        } else {
            LOGGER.info("Аутентификация не пройдена, возвращаемся на вкладку шифрования");
            switchToEncryptionTab();
        }
    }

    /**
     * Проверяет аутентификацию пользователя.
     *
     * @return true если аутентификация успешна, иначе false
     */
    private boolean checkAuthentication() {
        PasswordDatabase dbInstance = PasswordDatabase.getInstance();

        if (!dbInstance.isGuestMode() && dbInstance.isCryptoKeySet() && dbInstance.getCurrentMasterPassword() != null) {
            this.currentMasterPassword = dbInstance.getCurrentMasterPassword();
            LOGGER.info("Уже аутентифицирован");
            return true;
        }

        try {
            Stage stage = (Stage) mainContent.getScene().getWindow();
            String masterPassword = CryptoPassApp.requestAuthenticationWithPassword(stage);

            if (masterPassword != null && !masterPassword.isEmpty()) {
                this.currentMasterPassword = masterPassword;
                dbInstance.setCurrentMasterPassword(masterPassword);
                updateMainControllerStatus();
                LOGGER.info("Аутентификация успешна");
                return true;
            }

            LOGGER.warning("Аутентификация не пройдена");
            return false;
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка аутентификации: " + e.getMessage(), e);
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось открыть окно авторизации");
            return false;
        }
    }

    /**
     * Переключает на вкладку шифрования при отсутствии аутентификации.
     */
    private void switchToEncryptionTab() {
        try {
            TabPane tabPane = (TabPane) mainContent.getScene().lookup("#tabPane");
            if (tabPane != null) {
                for (Tab tab : tabPane.getTabs()) {
                    if (tab.getText().equals("Шифрование")) {
                        Platform.runLater(() -> tabPane.getSelectionModel().select(tab));
                        break;
                    }
                }
            }
        } catch (Exception e) {
            LOGGER.warning("Не удалось переключить вкладку: " + e.getMessage());
        }
    }

    /**
     * Блокирует или разблокирует форму ввода паролей.
     *
     * @param disable true для блокировки, false для разблокировки
     */
    private void disableForm(boolean disable) {
        if (serviceNameField != null) {
            serviceNameField.setDisable(disable);
            usernameField.setDisable(disable);
            passwordField.setDisable(disable);
            confirmPasswordField.setDisable(disable);
            notesArea.setDisable(disable);
            passwordsTable.setDisable(disable);
            searchField.setDisable(disable);
        }
    }

    /**
     * Обновляет данные (загружает пароли) после успешной аутентификации.
     */
    private void refreshData() {
        if (passwordsList != null) {
            loadPasswords();
        }
        statusLabel.setText("Готов к работе");
        statusLabel.setStyle("-fx-text-fill: #10b981;");
    }

    /**
     * Инициализирует базу данных в фоновом потоке.
     */
    private void initializeDatabase() {
        backgroundExecutor.submit(() -> {
            try {
                db = PasswordDatabase.getInstance();

                if (!db.isCryptoKeySet() || this.currentMasterPassword == null || this.currentMasterPassword.isEmpty()) {
                    LOGGER.warning("Крипто-ключ или мастер-пароль не установлены");
                    Platform.runLater(() -> {
                        showAlert(Alert.AlertType.ERROR, "Ошибка",
                                "Ошибка инициализации базы данных. Пожалуйста, перезапустите приложение.");
                    });
                    return;
                }

                Platform.runLater(() -> {
                    passwordsList = FXCollections.synchronizedObservableList(FXCollections.observableArrayList());
                    setupTable();
                    loadPasswords();
                    statusLabel.setText("Готов к работе");
                    statusLabel.setStyle("-fx-text-fill: #10b981;");
                });

            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Ошибка инициализации БД: " + e.getMessage(), e);
                Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка",
                        "Не удалось инициализировать базу данных: " + e.getMessage()));
            }
        });
    }

    /**
     * Настраивает таблицу для отображения паролей.
     */
    private void setupTable() {
        serviceColumn.setCellValueFactory(cellData ->
                new SimpleStringProperty(cellData.getValue().getServiceName()));
        usernameColumn.setCellValueFactory(cellData ->
                new SimpleStringProperty(cellData.getValue().getUsername()));
        notesColumn.setCellValueFactory(cellData -> {
            String notes = cellData.getValue().getNotes();
            if (notes == null || notes.isEmpty()) {
                return new SimpleStringProperty("—");
            }
            return new SimpleStringProperty(notes.length() > 50 ? notes.substring(0, 47) + "..." : notes);
        });
        dateColumn.setCellValueFactory(cellData ->
                new SimpleStringProperty(cellData.getValue().getFormattedUpdatedAt()));

        passwordsTable.setItems(passwordsList);

        passwordsTable.getSelectionModel().selectedItemProperty().addListener(
                (obs, oldSelection, newSelection) -> {
                    if (newSelection != null) {
                        loadPasswordToForm(newSelection);
                    }
                });
    }

    /**
     * Настраивает компоненты генератора паролей.
     */
    private void setupPasswordGenerator() {
        if (genLengthSlider == null) return;

        genLengthSlider.valueProperty().addListener((obs, oldVal, newVal) -> {
            int length = newVal.intValue();
            genLengthLabel.setText(length + " символов");
        });

        genLowerCheck.setSelected(true);
        genUpperCheck.setSelected(true);
        genDigitsCheck.setSelected(true);
        genSpecialCheck.setSelected(true);
        genAvoidAmbiguousCheck.setSelected(false);
        genLengthSlider.setValue(16);
    }

    /**
     * Генерирует случайный пароль на основе выбранных опций.
     */
    @FXML
    private void generatePassword() {
        if (passwordGenerator == null) return;

        PasswordGenerator.PasswordOptions options = new PasswordGenerator.PasswordOptions();
        options.setLength((int) genLengthSlider.getValue());
        options.setUseLowercase(genLowerCheck.isSelected());
        options.setUseUppercase(genUpperCheck.isSelected());
        options.setUseDigits(genDigitsCheck.isSelected());
        options.setUseSpecial(genSpecialCheck.isSelected());
        options.setAvoidAmbiguous(genAvoidAmbiguousCheck.isSelected());

        try {
            String password = passwordGenerator.generatePassword(options);
            generatedPasswordField.setText(password);

            PasswordStrengthChecker.StrengthResult result = strengthChecker.checkStrength(password);
            genStrengthLabel.setText(result.getLevel().getName() + " (" + result.getScore() + "%)");
            genStrengthLabel.getStyleClass().removeAll("strength-weak", "strength-fair", "strength-good", "strength-excellent");

            switch (result.getLevel()) {
                case WEAK -> genStrengthLabel.getStyleClass().add("strength-weak");
                case FAIR -> genStrengthLabel.getStyleClass().add("strength-fair");
                case GOOD -> genStrengthLabel.getStyleClass().add("strength-good");
                case EXCELLENT -> genStrengthLabel.getStyleClass().add("strength-excellent");
            }

            LOGGER.info(() -> "Сгенерирован новый пароль длиной " + options.getLength());
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка генерации пароля: " + e.getMessage(), e);
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка генерации пароля: " + e.getMessage());
        }
    }

    /**
     * Копирует сгенерированный пароль в буфер обмена.
     */
    @FXML
    private void copyGeneratedPassword() {
        String password = generatedPasswordField.getText();
        if (password != null && !password.isEmpty()) {
            copyToClipboard(password);
            showStatus("Пароль скопирован в буфер обмена", "success");
        }
    }

    /**
     * Использует сгенерированный пароль в форме ввода.
     */
    @FXML
    private void useGeneratedPassword() {
        String password = generatedPasswordField.getText();
        if (password != null && !password.isEmpty()) {
            passwordField.setText(password);
            confirmPasswordField.setText(password);
            showStatus("Пароль применён", "success");
        }
    }

    /**
     * Сохраняет пароль в базу данных (добавление или обновление).
     */
    @FXML
    private void savePassword() {
        if (!isInitialized || db == null || PasswordDatabase.getInstance().isGuestMode()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Необходимо авторизоваться для сохранения паролей");
            onTabSelected();
            return;
        }

        if (currentMasterPassword == null || currentMasterPassword.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Мастер-пароль не установлен. Выполните вход заново.");
            onTabSelected();
            return;
        }

        String serviceName = sanitizeInput(serviceNameField.getText().trim());
        String username = sanitizeInput(usernameField.getText().trim());
        String password = passwordField.getText();
        String confirmPassword = confirmPasswordField.getText();
        String notes = sanitizeInput(notesArea.getText());

        if (serviceName.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Введите название сервиса");
            return;
        }

        if (serviceName.length() > MAX_SERVICE_NAME_LENGTH) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение",
                    "Название сервиса слишком длинное (макс. " + MAX_SERVICE_NAME_LENGTH + " символов)");
            return;
        }

        if (username.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Введите имя пользователя");
            return;
        }

        if (username.length() > MAX_USERNAME_LENGTH) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение",
                    "Имя пользователя слишком длинное (макс. " + MAX_USERNAME_LENGTH + " символов)");
            return;
        }

        if (password.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Введите пароль");
            return;
        }

        if (password.length() > MAX_PASSWORD_LENGTH) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение",
                    "Пароль слишком длинный (макс. " + MAX_PASSWORD_LENGTH + " символов)");
            return;
        }

        if (!password.equals(confirmPassword)) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Пароли не совпадают");
            return;
        }

        if (notes.length() > MAX_NOTES_LENGTH) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение",
                    "Заметки слишком длинные (макс. " + MAX_NOTES_LENGTH + " символов)");
            return;
        }

        final String finalPassword = password;
        final String finalServiceName = serviceName;
        final String finalUsername = username;
        final String finalNotes = notes;

        backgroundExecutor.submit(() -> {
            try {
                // Проверяем дублирование перед сохранением
                if (currentEditingEntry == null && db.isPasswordExists(finalServiceName, finalUsername)) {
                    Platform.runLater(() -> {
                        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
                        confirm.setTitle("Дублирование записи");
                        confirm.setHeaderText(null);
                        confirm.setContentText("Запись для сервиса '" + finalServiceName +
                                "' и пользователя '" + finalUsername +
                                "' уже существует.\nХотите обновить существующую запись?");
                        if (confirm.showAndWait().orElse(ButtonType.CANCEL) == ButtonType.OK) {
                            // Нужно найти существующую запись и обновить её
                            backgroundExecutor.submit(() -> {
                                try {
                                    List<PasswordEntry> existing = db.searchPasswords(finalServiceName, currentMasterPassword);
                                    for (PasswordEntry entry : existing) {
                                        if (entry.getServiceName().equals(finalServiceName) &&
                                                entry.getUsername().equals(finalUsername)) {
                                            entry.setPassword(finalPassword);
                                            entry.setNotes(finalNotes);
                                            db.updatePassword(entry, currentMasterPassword);
                                            Platform.runLater(() -> {
                                                clearForm();
                                                loadPasswords();
                                                showStatus("Пароль обновлён", "success");
                                            });
                                            break;
                                        }
                                    }
                                } catch (Exception ex) {
                                    Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка",
                                            "Не удалось обновить пароль: " + ex.getMessage()));
                                }
                            });
                        }
                    });
                    return;
                }

                PasswordEntry entry;
                if (currentEditingEntry != null) {
                    entry = currentEditingEntry;
                    entry.setServiceName(finalServiceName);
                    entry.setUsername(finalUsername);
                    entry.setPassword(finalPassword);
                    entry.setNotes(finalNotes);
                    db.updatePassword(entry, currentMasterPassword);
                    Platform.runLater(() -> showStatus("Пароль обновлён", "success"));
                } else {
                    entry = new PasswordEntry();
                    entry.setServiceName(finalServiceName);
                    entry.setUsername(finalUsername);
                    entry.setPassword(finalPassword);
                    entry.setNotes(finalNotes);
                    db.addPassword(entry, currentMasterPassword);
                    Platform.runLater(() -> showStatus("Пароль сохранён", "success"));
                }

                Platform.runLater(() -> {
                    clearForm();
                    loadPasswords();
                });

                LOGGER.info(() -> "Сохранён пароль для сервиса: " + finalServiceName);
            } catch (SQLException e) {
                LOGGER.log(Level.SEVERE, "Ошибка сохранения пароля: " + e.getMessage(), e);
                String userMessage;
                if (e.getMessage().contains("UNIQUE constraint failed") ||
                        e.getMessage().contains("уже существует")) {
                    userMessage = "Запись для этого сервиса и пользователя уже существует!";
                } else {
                    userMessage = "Не удалось сохранить пароль: " + e.getMessage();
                }
                Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка", userMessage));
            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Ошибка сохранения пароля: " + e.getMessage(), e);
                Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка",
                        "Не удалось сохранить пароль: " + e.getMessage()));
            }
        });
    }

    /**
     * Очищает входные данные от потенциально опасных символов.
     *
     * @param input входная строка
     * @return очищенная строка
     */
    private String sanitizeInput(String input) {
        if (input == null) return "";
        return input.replaceAll("[<>\"'&]", "");
    }

    /**
     * Удаляет выбранную запись пароля.
     */
    @FXML
    private void deletePassword() {
        if (!isInitialized || db == null || PasswordDatabase.getInstance().isGuestMode()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Необходимо авторизоваться для удаления паролей");
            onTabSelected();
            return;
        }

        PasswordEntry selected = passwordsTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Выберите запись для удаления");
            return;
        }

        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.setTitle("Подтверждение удаления");
        confirm.setHeaderText(null);
        confirm.setContentText("Удалить пароль для сервиса \"" + selected.getServiceName() + "\"?");

        Optional<ButtonType> result = confirm.showAndWait();
        if (result.isPresent() && result.get() == ButtonType.OK) {
            backgroundExecutor.submit(() -> {
                try {
                    db.deletePassword(selected.getId());
                    Platform.runLater(() -> {
                        loadPasswords();
                        clearForm();
                        showStatus("Пароль удалён", "info");
                    });
                    LOGGER.info(() -> "Удалён пароль для сервиса: " + selected.getServiceName());
                } catch (SQLException e) {
                    LOGGER.log(Level.SEVERE, "Ошибка удаления пароля: " + e.getMessage(), e);
                    Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось удалить пароль"));
                }
            });
        }
    }

    /**
     * Копирует пароль выбранной записи в буфер обмена с автоматической очисткой.
     */
    @FXML
    private void copyPasswordToClipboard() {
        if (!isInitialized || db == null || PasswordDatabase.getInstance().isGuestMode()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Необходимо авторизоваться для копирования паролей");
            onTabSelected();
            return;
        }

        PasswordEntry selected = passwordsTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Выберите запись");
            return;
        }

        String password = selected.getPassword();
        if (password != null && !password.isEmpty()) {
            copyToClipboard(password);
            showStatus("Пароль скопирован в буфер обмена, будет автоматически удалён через " +
                    CLIPBOARD_CLEAR_DELAY_SECONDS + " секунд", "success");

            if (clipboardClearThread != null && clipboardClearThread.isAlive()) {
                clipboardClearThread.interrupt();
            }

            clipboardClearThread = new Thread(() -> {
                try {
                    Thread.sleep(CLIPBOARD_CLEAR_DELAY_SECONDS * 1000L);
                    Platform.runLater(() -> {
                        copyToClipboard("");
                        showStatus("Пароль автоматически удалён из буфера обмена", "info");
                    });
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            clipboardClearThread.setDaemon(true);
            clipboardClearThread.start();
        } else {
            showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось получить пароль");
        }
    }

    /**
     * Обновляет статус пользователя в главном контроллере.
     */
    private void updateMainControllerStatus() {
        try {
            TabPane tabPane = (TabPane) mainContent.getScene().lookup("#tabPane");
            if (tabPane != null && tabPane.getScene() != null) {
                LOGGER.info("Статус пользователя обновлен");
            }
        } catch (Exception e) {
            LOGGER.warning("Не удалось обновить статус: " + e.getMessage());
        }
    }

    /**
     * Копирует имя пользователя выбранной записи в буфер обмена.
     */
    @FXML
    private void copyUsernameToClipboard() {
        if (!isInitialized || db == null || PasswordDatabase.getInstance().isGuestMode()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Необходимо авторизоваться для копирования");
            onTabSelected();
            return;
        }

        PasswordEntry selected = passwordsTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showAlert(Alert.AlertType.WARNING, "Предупреждение", "Выберите запись");
            return;
        }

        copyToClipboard(selected.getUsername());
        showStatus("Имя пользователя скопировано", "success");
    }

    /**
     * Выполняет поиск паролей по сервису, пользователю или заметкам.
     */
    @FXML
    private void searchPasswords() {
        if (!isInitialized || db == null) {
            return;
        }

        if (currentMasterPassword == null || currentMasterPassword.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Мастер-пароль не установлен");
            onTabSelected();
            return;
        }

        String searchTerm = sanitizeInput(searchField.getText().trim());
        if (searchTerm.isEmpty()) {
            loadPasswords();
        } else {
            backgroundExecutor.submit(() -> {
                try {
                    List<PasswordEntry> results = db.searchPasswords(searchTerm, currentMasterPassword);
                    Platform.runLater(() -> {
                        passwordsList.setAll(results);
                        showStatus("Найдено записей: " + results.size(), "info");
                    });
                } catch (Exception e) {
                    LOGGER.log(Level.SEVERE, "Ошибка поиска: " + e.getMessage(), e);
                    Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка", "Ошибка поиска: " + e.getMessage()));
                }
            });
        }
    }

    /**
     * Очищает поле поиска и загружает все пароли.
     */
    @FXML
    private void clearSearch() {
        searchField.clear();
        loadPasswords();
    }

    /**
     * Создаёт новую запись пароля (очищает форму).
     */
    @FXML
    private void newPassword() {
        if (!isInitialized || db == null || PasswordDatabase.getInstance().isGuestMode()) {
            showAlert(Alert.AlertType.WARNING, "Доступ запрещен", "Необходимо авторизоваться");
            onTabSelected();
            return;
        }

        clearForm();
        currentEditingEntry = null;
        serviceNameField.requestFocus();
        showStatus("Создание новой записи", "info");
    }

    /**
     * Показывает пароль в диалоговом окне.
     */
    @FXML
    private void togglePasswordVisibility() {
        if (passwordField.getText() != null && !passwordField.getText().isEmpty()) {
            Alert alert = new Alert(Alert.AlertType.INFORMATION);
            alert.setTitle("Пароль");
            alert.setHeaderText(null);
            alert.setContentText("Текущий пароль: " + passwordField.getText());
            alert.showAndWait();
        }
    }

    /**
     * Загружает список всех паролей из базы данных.
     */
    private void loadPasswords() {
        if (db == null || currentMasterPassword == null || currentMasterPassword.isEmpty()) {
            LOGGER.warning("Невозможно загрузить пароли: db=" + (db == null) +
                    ", masterPassword=" + (currentMasterPassword == null));
            return;
        }

        backgroundExecutor.submit(() -> {
            try {
                List<PasswordEntry> passwords = db.getAllPasswords(currentMasterPassword);
                Platform.runLater(() -> {
                    if (passwordsList != null) {
                        passwordsList.setAll(passwords);
                        showStatus("Загружено записей: " + passwords.size(), "info");
                    }
                });
            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Ошибка загрузки паролей: " + e.getMessage(), e);
                Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось загрузить пароли: " + e.getMessage()));
            }
        });
    }

    /**
     * Загружает выбранную запись пароля в форму для редактирования.
     *
     * @param entry выбранная запись
     */
    private void loadPasswordToForm(PasswordEntry entry) {
        currentEditingEntry = entry;
        serviceNameField.setText(entry.getServiceName());
        usernameField.setText(entry.getUsername());
        notesArea.setText(entry.getNotes());

        String decryptedPassword = entry.getPassword();
        if (decryptedPassword != null && !decryptedPassword.isEmpty() && !decryptedPassword.equals("[Ошибка расшифровки]")) {
            passwordField.setText(decryptedPassword);
            confirmPasswordField.setText(decryptedPassword);
        } else {
            backgroundExecutor.submit(() -> {
                try {
                    PasswordEntry fullEntry = db.getPasswordById(entry.getId(), currentMasterPassword);
                    if (fullEntry != null && fullEntry.getPassword() != null) {
                        String decrypted = fullEntry.getPassword();
                        Platform.runLater(() -> {
                            passwordField.setText(decrypted);
                            confirmPasswordField.setText(decrypted);
                            entry.setPassword(decrypted);
                        });
                    }
                } catch (Exception e) {
                    LOGGER.log(Level.SEVERE, "Ошибка расшифровки: " + e.getMessage(), e);
                    Platform.runLater(() -> showAlert(Alert.AlertType.ERROR, "Ошибка", "Не удалось расшифровать пароль"));
                }
            });
        }
    }

    /**
     * Очищает форму ввода пароля.
     */
    private void clearForm() {
        serviceNameField.clear();
        usernameField.clear();
        passwordField.clear();
        confirmPasswordField.clear();
        notesArea.clear();
        currentEditingEntry = null;
    }

    /**
     * Копирует текст в системный буфер обмена.
     *
     * @param text текст для копирования
     */
    private void copyToClipboard(String text) {
        ClipboardContent content = new ClipboardContent();
        content.putString(text);
        clipboard.setContent(content);
    }

    /**
     * Отображает временный статус в строке состояния.
     *
     * @param message текст статуса
     * @param type тип статуса (success, error, info)
     */
    private void showStatus(String message, String type) {
        if (statusLabel != null) {
            statusLabel.setText(message);
            String color = switch (type) {
                case "success" -> "#10b981";
                case "error" -> "#ef4444";
                default -> "#94a3b8";
            };
            statusLabel.setStyle("-fx-text-fill: " + color + ";");
        }

        new Thread(() -> {
            try {
                Thread.sleep(3000);
                Platform.runLater(() -> {
                    if (statusLabel != null && statusLabel.getText().equals(message)) {
                        statusLabel.setText("Готов");
                        statusLabel.setStyle("-fx-text-fill: #94a3b8");
                    }
                });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }).start();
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

    /**
     * Корректно завершает работу контроллера, останавливая фоновые потоки.
     */
    public void shutdown() {
        backgroundExecutor.shutdown();
        try {
            if (!backgroundExecutor.awaitTermination(5, TimeUnit.SECONDS)) {
                backgroundExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            backgroundExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
        if (clipboardClearThread != null && clipboardClearThread.isAlive()) {
            clipboardClearThread.interrupt();
        }
    }

    /**
     * Устанавливает мастер-пароль для операций с базой данных.
     *
     * @param masterPassword мастер-пароль
     */
    public void setCurrentMasterPassword(String masterPassword) {
        this.currentMasterPassword = masterPassword;
    }
}