package com.cryptopass.db;

import com.cryptopass.cryptography.CryptoService;
import com.cryptopass.models.PasswordEntry;
import com.cryptopass.utils.LoggerConfig;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Класс для работы с базой данных SQLite.
 * Управляет пользователями и сохранёнными паролями.
 * Все пароли хранятся в зашифрованном виде с использованием AES-GCM.
 * Реализован как синглтон.
 */
public class PasswordDatabase {
    private static final Logger LOGGER = LoggerConfig.getLogger(PasswordDatabase.class);
    private static final String DB_PATH = "cryptopass_passwords.db";
    private static PasswordDatabase instance;
    private Connection connection;
    private final CryptoService cryptoService;
    private String currentUser;
    private Long currentUserId;
    private boolean guestMode = false;
    private String currentMasterPassword;

    private static final String AES_GCM_ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;
    private static final int KEY_LENGTH = 256;
    private static final int PBKDF2_ITERATIONS = 310000;
    private static final int SALT_LENGTH = 32;

    private PasswordDatabase() {
        cryptoService = CryptoService.getInstance();
        initializeDatabase();
    }

    /**
     * Возвращает единственный экземпляр базы данных.
     *
     * @return экземпляр PasswordDatabase
     */
    public static synchronized PasswordDatabase getInstance() {
        if (instance == null) {
            instance = new PasswordDatabase();
        }
        return instance;
    }

    // ==================== ИНИЦИАЛИЗАЦИЯ ====================

    /**
     * Инициализирует подключение к базе данных и создаёт необходимые таблицы.
     */
    private void initializeDatabase() {
        try {
            connection = getConnection();
            createTables();
            LOGGER.info("База данных инициализирована: " + DB_PATH);
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Ошибка инициализации: " + e.getMessage(), e);
        }
    }

    /**
     * Создаёт соединение с базой данных SQLite.
     *
     * @return объект Connection
     * @throws SQLException если произошла ошибка подключения
     */
    private Connection getConnection() throws SQLException {
        return DriverManager.getConnection("jdbc:sqlite:" + DB_PATH);
    }

    /**
     * Создаёт таблицы users и passwords, если они не существуют.
     *
     * @throws SQLException если произошла ошибка выполнения SQL
     */
    private void createTables() throws SQLException {
        String createUsersTable = """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nickname TEXT UNIQUE NOT NULL,
                master_key_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
        """;

        String createPasswordsTable = """
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                service_name TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_password TEXT NOT NULL,
                notes TEXT,
                crypto_salt TEXT NOT NULL,
                crypto_iv TEXT NOT NULL,
                crypto_algorithm TEXT DEFAULT 'AES-256-GCM',
                crypto_iterations INTEGER DEFAULT 310000,
                crypto_key_length INTEGER DEFAULT 256,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                UNIQUE(user_id, service_name, username)
            )
        """;

        try (Statement stmt = connection.createStatement()) {
            stmt.execute(createUsersTable);
            stmt.execute(createPasswordsTable);
            LOGGER.info("Таблицы созданы/проверены");
        }
    }

    // ==================== РАБОТА С ПОЛЬЗОВАТЕЛЯМИ ====================

    /**
     * Проверяет существование пользователя с указанным никнеймом.
     *
     * @param nickname никнейм пользователя
     * @return true если пользователь существует, иначе false
     */
    public boolean userExists(String nickname) {
        String sql = "SELECT id FROM users WHERE nickname = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, nickname);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            LOGGER.log(Level.SEVERE, "Ошибка проверки пользователя", e);
            return false;
        }
    }

    /**
     * Создаёт нового пользователя.
     *
     * @param nickname никнейм пользователя
     * @param masterPassword мастер-пароль
     * @throws Exception если произошла ошибка
     */
    public void initUser(String nickname, String masterPassword) throws Exception {
        byte[] salt = generateSalt();
        cryptoService.initMasterKey(masterPassword.toCharArray(), salt);
        this.currentMasterPassword = masterPassword;

        String saltBase64 = Base64.getEncoder().encodeToString(salt);
        String masterKeyHash = hashMasterPassword(masterPassword, salt);

        String sql = "INSERT INTO users (nickname, master_key_hash, salt) VALUES (?, ?, ?)";
        try (PreparedStatement pstmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            pstmt.setString(1, nickname);
            pstmt.setString(2, masterKeyHash);
            pstmt.setString(3, saltBase64);
            pstmt.executeUpdate();

            try (ResultSet rs = pstmt.getGeneratedKeys()) {
                if (rs.next()) {
                    currentUserId = rs.getLong(1);
                }
            }
        }

        currentUser = nickname;
        guestMode = false;
    }

    /**
     * Проверяет корректность мастер-пароля для пользователя.
     *
     * @param nickname никнейм пользователя
     * @param password мастер-пароль для проверки
     * @return true если пароль верен, иначе false
     * @throws Exception если произошла ошибка
     */
    public boolean verifyMasterPassword(String nickname, String password) throws Exception {
        String sql = "SELECT salt, master_key_hash FROM users WHERE nickname = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, nickname);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    String storedHash = rs.getString("master_key_hash");
                    byte[] salt = Base64.getDecoder().decode(rs.getString("salt"));
                    String computedHash = hashMasterPassword(password, salt);
                    return storedHash.equals(computedHash);
                }
                return false;
            }
        }
    }

    /**
     * Загружает данные пользователя и инициализирует крипто-ключ.
     *
     * @param nickname никнейм пользователя
     * @param masterPassword мастер-пароль
     * @throws Exception если произошла ошибка
     */
    public void loadUser(String nickname, String masterPassword) throws Exception {
        String sql = "SELECT id, salt FROM users WHERE nickname = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, nickname);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    byte[] salt = Base64.getDecoder().decode(rs.getString("salt"));
                    cryptoService.initMasterKey(masterPassword.toCharArray(), salt);
                    this.currentMasterPassword = masterPassword;
                    currentUser = nickname;
                    currentUserId = rs.getLong("id");
                    guestMode = false;
                    updateLastLogin(nickname);
                } else {
                    throw new SecurityException("Пользователь не найден");
                }
            }
        }
    }

    /**
     * Вычисляет хеш мастер-пароля.
     *
     * @param password пароль
     * @param salt соль
     * @return хеш в формате Base64
     * @throws Exception если произошла ошибка
     */
    private String hashMasterPassword(String password, byte[] salt) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(salt);
        byte[] hash = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }

    /**
     * Обновляет время последнего входа пользователя.
     *
     * @param nickname никнейм пользователя
     */
    private void updateLastLogin(String nickname) {
        String sql = "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE nickname = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, nickname);
            pstmt.executeUpdate();
        } catch (SQLException e) {
            LOGGER.log(Level.WARNING, "Не удалось обновить last_login", e);
        }
    }

    /**
     * Проверяет, активен ли гостевой режим.
     *
     * @return true если гостевой режим активен
     */
    public boolean isGuestMode() { return guestMode; }

    /**
     * Устанавливает режим гостя.
     *
     * @param guestMode true для активации гостевого режима
     */
    public void setGuestMode(boolean guestMode) {
        this.guestMode = guestMode;
        if (guestMode) {
            currentUser = null;
            currentUserId = null;
            currentMasterPassword = null;
            cryptoService.clearMasterKey();
        }
    }

    /**
     * Возвращает текущего пользователя.
     *
     * @return никнейм текущего пользователя
     */
    public String getCurrentUser() { return currentUser; }

    /**
     * Возвращает ID текущего пользователя.
     *
     * @return ID пользователя
     */
    public Long getCurrentUserId() { return currentUserId; }

    /**
     * Проверяет, установлен ли крипто-ключ.
     *
     * @return true если ключ установлен
     */
    public boolean isCryptoKeySet() { return cryptoService.isMasterKeySet(); }

    /**
     * Возвращает текущий мастер-пароль.
     *
     * @return мастер-пароль
     */
    public String getCurrentMasterPassword() { return currentMasterPassword; }

    /**
     * Устанавливает текущий мастер-пароль.
     *
     * @param masterPassword мастер-пароль
     */
    public void setCurrentMasterPassword(String masterPassword) {
        this.currentMasterPassword = masterPassword;
    }

    // ==================== РАБОТА С ПАРОЛЯМИ ====================

    /**
     * Получает эффективный пароль для криптоопераций.
     *
     * @param masterPassword мастер-пароль (может быть null)
     * @return мастер-пароль
     * @throws IllegalStateException если пароль не установлен
     */
    private String getEffectivePassword(String masterPassword) {
        if (masterPassword != null) return masterPassword;
        if (currentMasterPassword != null) return currentMasterPassword;
        throw new IllegalStateException("Мастер-пароль не установлен. Выполните вход в систему.");
    }

    /**
     * Проверяет, существует ли уже запись с таким сервисом и именем пользователя.
     *
     * @param serviceName название сервиса
     * @param username имя пользователя
     * @return true если запись существует
     * @throws SQLException если произошла ошибка
     */
    public boolean isPasswordExists(String serviceName, String username) throws SQLException {
        if (guestMode || currentUserId == null) return false;

        String sql = "SELECT id FROM passwords WHERE user_id = ? AND service_name = ? AND username = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setLong(1, currentUserId);
            pstmt.setString(2, serviceName);
            pstmt.setString(3, username);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    /**
     * Проверяет, существует ли запись (исключая текущую) для обновления.
     *
     * @param entry запись для проверки
     * @return true если существует дубликат
     * @throws SQLException если произошла ошибка
     */
    private boolean isDuplicateExceptSelf(PasswordEntry entry) throws SQLException {
        if (guestMode || currentUserId == null) return false;

        String sql = "SELECT id FROM passwords WHERE user_id = ? AND service_name = ? AND username = ? AND id != ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setLong(1, currentUserId);
            pstmt.setString(2, entry.getServiceName());
            pstmt.setString(3, entry.getUsername());
            pstmt.setInt(4, entry.getId());
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    /**
     * Добавляет новую запись пароля.
     *
     * @param entry запись пароля
     * @param masterPassword мастер-пароль
     * @throws Exception если произошла ошибка
     */
    public void addPassword(PasswordEntry entry, String masterPassword) throws Exception {
        String effectivePassword = getEffectivePassword(masterPassword);

        if (guestMode || currentUserId == null) {
            throw new IllegalStateException("Доступ запрещён");
        }

        // Проверяем, существует ли уже такая запись
        if (isPasswordExists(entry.getServiceName(), entry.getUsername())) {
            throw new SQLException("Запись для сервиса '" + entry.getServiceName() +
                    "' и пользователя '" + entry.getUsername() + "' уже существует");
        }

        byte[] cryptoSalt = generateSalt();
        byte[] cryptoIv = generateIV();

        String encryptedPassword = encryptWithMasterPassword(
                entry.getPassword(),
                effectivePassword,
                cryptoSalt,
                cryptoIv
        );

        String sql = """
            INSERT INTO passwords (
                user_id, service_name, username, encrypted_password, notes,
                crypto_salt, crypto_iv, crypto_algorithm, crypto_iterations, crypto_key_length
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;

        try (PreparedStatement pstmt = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            pstmt.setLong(1, currentUserId);
            pstmt.setString(2, entry.getServiceName());
            pstmt.setString(3, entry.getUsername());
            pstmt.setString(4, encryptedPassword);
            pstmt.setString(5, entry.getNotes());
            pstmt.setString(6, Base64.getEncoder().encodeToString(cryptoSalt));
            pstmt.setString(7, Base64.getEncoder().encodeToString(cryptoIv));
            pstmt.setString(8, "AES-256-GCM");
            pstmt.setInt(9, PBKDF2_ITERATIONS);
            pstmt.setInt(10, KEY_LENGTH);

            int affectedRows = pstmt.executeUpdate();

            if (affectedRows > 0) {
                try (ResultSet rs = pstmt.getGeneratedKeys()) {
                    if (rs.next()) {
                        entry.setId(rs.getInt(1));
                    }
                }
            }
        } catch (SQLException e) {
            if (e.getMessage().contains("UNIQUE constraint failed")) {
                throw new SQLException("Запись для сервиса '" + entry.getServiceName() +
                        "' и пользователя '" + entry.getUsername() + "' уже существует");
            }
            throw e;
        }

        LOGGER.info(() -> "Пароль добавлен для сервиса: " + entry.getServiceName());
    }

    /**
     * Возвращает список всех паролей пользователя.
     *
     * @param masterPassword мастер-пароль
     * @return список записей паролей
     * @throws Exception если произошла ошибка
     */
    public List<PasswordEntry> getAllPasswords(String masterPassword) throws Exception {
        List<PasswordEntry> passwords = new ArrayList<>();
        if (guestMode || currentUserId == null) return passwords;

        String effectivePassword = getEffectivePassword(masterPassword);

        String sql = "SELECT * FROM passwords WHERE user_id = ? ORDER BY service_name ASC";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setLong(1, currentUserId);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    PasswordEntry entry = mapResultSetToEntry(rs);
                    try {
                        String decrypted = decryptWithMasterPassword(
                                entry.getEncryptedPassword(),
                                effectivePassword,
                                Base64.getDecoder().decode(rs.getString("crypto_salt")),
                                Base64.getDecoder().decode(rs.getString("crypto_iv"))
                        );
                        entry.setPassword(decrypted);
                        passwords.add(entry);
                    } catch (Exception e) {
                        LOGGER.log(Level.WARNING, "Не удалось расшифровать пароль для ID: " + entry.getId(), e);
                        entry.setPassword("[Ошибка расшифровки]");
                        passwords.add(entry);
                    }
                }
            }
        }
        return passwords;
    }

    /**
     * Выполняет поиск паролей по сервису, логину или заметкам.
     *
     * @param searchTerm поисковый запрос
     * @param masterPassword мастер-пароль
     * @return список найденных записей
     * @throws Exception если произошла ошибка
     */
    public List<PasswordEntry> searchPasswords(String searchTerm, String masterPassword) throws Exception {
        List<PasswordEntry> passwords = new ArrayList<>();
        if (guestMode || currentUserId == null || searchTerm == null || searchTerm.isEmpty()) {
            return passwords;
        }

        String effectivePassword = getEffectivePassword(masterPassword);

        String escapedTerm = escapeSearchTerm(searchTerm);
        String pattern = "%" + escapedTerm + "%";

        String sql = """
            SELECT * FROM passwords 
            WHERE user_id = ? 
            AND (service_name LIKE ? ESCAPE '\\' 
                 OR username LIKE ? ESCAPE '\\' 
                 OR notes LIKE ? ESCAPE '\\')
            ORDER BY service_name ASC
        """;

        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setLong(1, currentUserId);
            pstmt.setString(2, pattern);
            pstmt.setString(3, pattern);
            pstmt.setString(4, pattern);

            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    PasswordEntry entry = mapResultSetToEntry(rs);
                    String decrypted = decryptWithMasterPassword(
                            entry.getEncryptedPassword(),
                            effectivePassword,
                            Base64.getDecoder().decode(rs.getString("crypto_salt")),
                            Base64.getDecoder().decode(rs.getString("crypto_iv"))
                    );
                    entry.setPassword(decrypted);
                    passwords.add(entry);
                }
            }
        }
        return passwords;
    }

    /**
     * Обновляет существующую запись пароля.
     *
     * @param entry запись с новыми данными
     * @param masterPassword мастер-пароль
     * @throws Exception если произошла ошибка
     */
    public void updatePassword(PasswordEntry entry, String masterPassword) throws Exception {
        String effectivePassword = getEffectivePassword(masterPassword);

        if (guestMode || currentUserId == null) {
            throw new IllegalStateException("Доступ запрещён");
        }

        // Проверяем, не создаёт ли обновление конфликт с другой записью
        if (isDuplicateExceptSelf(entry)) {
            throw new SQLException("Запись для сервиса '" + entry.getServiceName() +
                    "' и пользователя '" + entry.getUsername() + "' уже существует");
        }

        String getCryptoSql = "SELECT crypto_salt, crypto_iv FROM passwords WHERE id = ? AND user_id = ?";
        byte[] cryptoSalt, cryptoIv;

        try (PreparedStatement pstmt = connection.prepareStatement(getCryptoSql)) {
            pstmt.setInt(1, entry.getId());
            pstmt.setLong(2, currentUserId);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    cryptoSalt = Base64.getDecoder().decode(rs.getString("crypto_salt"));
                    cryptoIv = Base64.getDecoder().decode(rs.getString("crypto_iv"));
                } else {
                    throw new SQLException("Пароль не найден");
                }
            }
        }

        String encryptedPassword = encryptWithMasterPassword(
                entry.getPassword(),
                effectivePassword,
                cryptoSalt,
                cryptoIv
        );

        String sql = """
            UPDATE passwords 
            SET service_name = ?, username = ?, encrypted_password = ?, notes = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND user_id = ?
        """;

        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, entry.getServiceName());
            pstmt.setString(2, entry.getUsername());
            pstmt.setString(3, encryptedPassword);
            pstmt.setString(4, entry.getNotes());
            pstmt.setInt(5, entry.getId());
            pstmt.setLong(6, currentUserId);
            pstmt.executeUpdate();
        }

        LOGGER.info(() -> "Пароль обновлён для сервиса: " + entry.getServiceName());
    }

    /**
     * Удаляет запись пароля по ID.
     *
     * @param id ID записи
     * @throws SQLException если произошла ошибка
     */
    public void deletePassword(int id) throws SQLException {
        if (guestMode || currentUserId == null) {
            throw new IllegalStateException("Доступ запрещён");
        }

        String sql = "DELETE FROM passwords WHERE id = ? AND user_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, id);
            pstmt.setLong(2, currentUserId);
            pstmt.executeUpdate();
            LOGGER.info("Пароль удалён, ID: " + id);
        }
    }

    /**
     * Возвращает запись пароля по ID.
     *
     * @param id ID записи
     * @param masterPassword мастер-пароль
     * @return запись пароля или null
     * @throws Exception если произошла ошибка
     */
    public PasswordEntry getPasswordById(int id, String masterPassword) throws Exception {
        if (guestMode || currentUserId == null) return null;

        String effectivePassword = getEffectivePassword(masterPassword);

        String sql = "SELECT * FROM passwords WHERE id = ? AND user_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setInt(1, id);
            pstmt.setLong(2, currentUserId);
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    PasswordEntry entry = mapResultSetToEntry(rs);
                    String decrypted = decryptWithMasterPassword(
                            entry.getEncryptedPassword(),
                            effectivePassword,
                            Base64.getDecoder().decode(rs.getString("crypto_salt")),
                            Base64.getDecoder().decode(rs.getString("crypto_iv"))
                    );
                    entry.setPassword(decrypted);
                    return entry;
                }
            }
        }
        return null;
    }

    /**
     * Возвращает количество сохранённых паролей.
     *
     * @return количество паролей
     * @throws SQLException если произошла ошибка
     */
    public int getPasswordCount() throws SQLException {
        if (guestMode || currentUserId == null) return 0;
        String sql = "SELECT COUNT(*) FROM passwords WHERE user_id = ?";
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setLong(1, currentUserId);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.getInt(1);
            }
        }
    }

    // ==================== КРИПТОГРАФИЧЕСКИЕ МЕТОДЫ ====================

    /**
     * Шифрует данные с использованием мастер-пароля.
     *
     * @param data данные для шифрования
     * @param masterPassword мастер-пароль
     * @param salt соль
     * @param iv вектор инициализации
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка
     */
    private String encryptWithMasterPassword(String data, String masterPassword, byte[] salt, byte[] iv) throws Exception {
        byte[] derivedKey = deriveKey(masterPassword, salt);
        return encryptWithKey(data, derivedKey, iv);
    }

    /**
     * Расшифровывает данные с использованием мастер-пароля.
     *
     * @param encryptedData зашифрованные данные
     * @param masterPassword мастер-пароль
     * @param salt соль
     * @param iv вектор инициализации
     * @return расшифрованные данные
     * @throws Exception если произошла ошибка
     */
    private String decryptWithMasterPassword(String encryptedData, String masterPassword, byte[] salt, byte[] iv) throws Exception {
        byte[] derivedKey = deriveKey(masterPassword, salt);
        return decryptWithKey(encryptedData, derivedKey, iv);
    }

    /**
     * Получает ключ из пароля с использованием PBKDF2.
     *
     * @param password пароль
     * @param salt соль
     * @return байтовый массив ключа
     * @throws Exception если произошла ошибка
     */
    private byte[] deriveKey(String password, byte[] salt) throws Exception {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH);
            SecretKey tmp = factory.generateSecret(spec);
            return tmp.getEncoded();
        } catch (Exception e) {
            LOGGER.warning("PBKDF2WithHmacSHA256 недоступен, используем PBKDF2WithHmacSHA1: " + e.getMessage());
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_LENGTH);
            SecretKey tmp = factory.generateSecret(spec);
            return tmp.getEncoded();
        }
    }

    /**
     * Шифрует данные с использованием ключа.
     *
     * @param data данные для шифрования
     * @param key ключ
     * @param iv вектор инициализации
     * @return зашифрованные данные в формате Base64
     * @throws Exception если произошла ошибка
     */
    private String encryptWithKey(String data, byte[] key, byte[] iv) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

        Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);

        byte[] encrypted = cipher.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * Расшифровывает данные с использованием ключа.
     *
     * @param encryptedData зашифрованные данные
     * @param key ключ
     * @param iv вектор инициализации
     * @return расшифрованные данные
     * @throws Exception если произошла ошибка
     */
    private String decryptWithKey(String encryptedData, byte[] key, byte[] iv) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);

        Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);

        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(encryptedData));
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /**
     * Генерирует случайную соль.
     *
     * @return байтовый массив соли
     */
    private byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    /**
     * Генерирует случайный вектор инициализации.
     *
     * @return байтовый массив IV
     */
    private byte[] generateIV() {
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    // ==================== ВСПОМОГАТЕЛЬНЫЕ МЕТОДЫ ====================

    /**
     * Экранирует специальные символы для поиска в SQL.
     *
     * @param term поисковый запрос
     * @return экранированная строка
     */
    private String escapeSearchTerm(String term) {
        if (term == null) return "";
        return term.replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_");
    }

    /**
     * Преобразует ResultSet в объект PasswordEntry.
     *
     * @param rs ResultSet
     * @return объект PasswordEntry
     * @throws SQLException если произошла ошибка
     */
    private PasswordEntry mapResultSetToEntry(ResultSet rs) throws SQLException {
        PasswordEntry entry = new PasswordEntry();
        entry.setId(rs.getInt("id"));
        entry.setServiceName(rs.getString("service_name"));
        entry.setUsername(rs.getString("username"));
        entry.setEncryptedPassword(rs.getString("encrypted_password"));
        entry.setNotes(rs.getString("notes"));

        String createdAt = rs.getString("created_at");
        if (createdAt != null) {
            try {
                entry.setCreatedAt(LocalDateTime.parse(createdAt.replace(" ", "T")));
            } catch (Exception e) {
                LOGGER.warning("Не удалось распарсить created_at: " + createdAt);
            }
        }

        String updatedAt = rs.getString("updated_at");
        if (updatedAt != null) {
            try {
                entry.setUpdatedAt(LocalDateTime.parse(updatedAt.replace(" ", "T")));
            } catch (Exception e) {
                LOGGER.warning("Не удалось распарсить updated_at: " + updatedAt);
            }
        }

        return entry;
    }

    /**
     * Проверяет и восстанавливает соединение с базой данных.
     */
    private void checkConnection() {
        try {
            if (connection == null || connection.isClosed()) {
                connection = getConnection();
                createTables();
            }
        } catch (SQLException e) {
            LOGGER.log(Level.SEVERE, "Ошибка переподключения", e);
        }
    }

    /**
     * Закрывает соединение с базой данных.
     */
    public void close() {
        try {
            if (connection != null && !connection.isClosed()) {
                connection.close();
                LOGGER.info("Соединение закрыто");
            }
        } catch (SQLException e) {
            LOGGER.log(Level.SEVERE, "Ошибка закрытия", e);
        }
    }
}