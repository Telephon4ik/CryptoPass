package com.cryptopass.utils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Утилитарный класс для работы с файлами.
 * Предоставляет методы для чтения и записи файлов.
 */
public class FileUtils {

    /**
     * Читает файл и возвращает его содержимое в виде байтового массива.
     *
     * @param filePath путь к файлу
     * @return содержимое файла в виде байтового массива
     * @throws IOException если произошла ошибка чтения файла
     */
    public static byte[] readFile(String filePath) throws IOException {
        Path path = Paths.get(filePath);
        return Files.readAllBytes(path);
    }

    /**
     * Записывает байтовые данные в файл.
     *
     * @param filePath путь к файлу для записи
     * @param data байтовый массив для записи
     * @throws IOException если произошла ошибка записи файла
     */
    public static void writeFile(String filePath, byte[] data) throws IOException {
        Path path = Paths.get(filePath);
        Files.write(path, data);
    }

    /**
     * Возвращает расширение файла.
     *
     * @param fileName имя файла
     * @return расширение файла (включая точку) или пустая строка
     */
    public static String getFileExtension(String fileName) {
        int lastDot = fileName.lastIndexOf(".");
        if (lastDot > 0) {
            return fileName.substring(lastDot);
        }
        return "";
    }
}