package com.cryptopass.models;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/**
 * Модель записи пароля.
 * Содержит информацию о сервисе, имени пользователя, пароле,
 * заметках и временных метках создания и обновления.
 */
public class PasswordEntry {
    private int id;
    private String serviceName;
    private String username;
    private String encryptedPassword;
    private String password;
    private String notes;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;

    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /**
     * Создаёт новую запись пароля с текущей датой и временем.
     */
    public PasswordEntry() {
        this.createdAt = LocalDateTime.now();
        this.updatedAt = LocalDateTime.now();
    }

    /**
     * Создаёт новую запись пароля с указанными параметрами.
     *
     * @param serviceName название сервиса
     * @param username имя пользователя
     * @param encryptedPassword зашифрованный пароль
     * @param notes заметки
     */
    public PasswordEntry(String serviceName, String username, String encryptedPassword, String notes) {
        this();
        this.serviceName = serviceName;
        this.username = username;
        this.encryptedPassword = encryptedPassword;
        this.notes = notes;
    }

    /**
     * Возвращает ID записи.
     *
     * @return ID записи
     */
    public int getId() { return id; }

    /**
     * Устанавливает ID записи.
     *
     * @param id ID записи
     */
    public void setId(int id) { this.id = id; }

    /**
     * Возвращает название сервиса.
     *
     * @return название сервиса
     */
    public String getServiceName() { return serviceName; }

    /**
     * Устанавливает название сервиса.
     *
     * @param serviceName название сервиса
     */
    public void setServiceName(String serviceName) { this.serviceName = serviceName; }

    /**
     * Возвращает имя пользователя.
     *
     * @return имя пользователя
     */
    public String getUsername() { return username; }

    /**
     * Устанавливает имя пользователя.
     *
     * @param username имя пользователя
     */
    public void setUsername(String username) { this.username = username; }

    /**
     * Возвращает зашифрованный пароль.
     *
     * @return зашифрованный пароль
     */
    public String getEncryptedPassword() { return encryptedPassword; }

    /**
     * Устанавливает зашифрованный пароль.
     *
     * @param encryptedPassword зашифрованный пароль
     */
    public void setEncryptedPassword(String encryptedPassword) { this.encryptedPassword = encryptedPassword; }

    /**
     * Возвращает расшифрованный пароль.
     *
     * @return расшифрованный пароль
     */
    public String getPassword() { return password; }

    /**
     * Устанавливает расшифрованный пароль.
     *
     * @param password расшифрованный пароль
     */
    public void setPassword(String password) { this.password = password; }

    /**
     * Возвращает заметки.
     *
     * @return заметки
     */
    public String getNotes() { return notes; }

    /**
     * Устанавливает заметки.
     *
     * @param notes заметки
     */
    public void setNotes(String notes) { this.notes = notes; }

    /**
     * Возвращает дату и время создания.
     *
     * @return дата и время создания
     */
    public LocalDateTime getCreatedAt() { return createdAt; }

    /**
     * Устанавливает дату и время создания.
     *
     * @param createdAt дата и время создания
     */
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }

    /**
     * Возвращает дату и время последнего обновления.
     *
     * @return дата и время последнего обновления
     */
    public LocalDateTime getUpdatedAt() { return updatedAt; }

    /**
     * Устанавливает дату и время последнего обновления.
     *
     * @param updatedAt дата и время последнего обновления
     */
    public void setUpdatedAt(LocalDateTime updatedAt) { this.updatedAt = updatedAt; }

    /**
     * Возвращает отформатированную дату создания.
     *
     * @return строка с датой и временем создания
     */
    public String getFormattedCreatedAt() {
        return createdAt != null ? createdAt.format(FORMATTER) : "";
    }

    /**
     * Возвращает отформатированную дату последнего обновления.
     *
     * @return строка с датой и временем последнего обновления
     */
    public String getFormattedUpdatedAt() {
        return updatedAt != null ? updatedAt.format(FORMATTER) : "";
    }

    /**
     * Возвращает строковое представление записи.
     *
     * @return строка в формате "сервис - пользователь"
     */
    @Override
    public String toString() {
        return serviceName + " - " + username;
    }
}