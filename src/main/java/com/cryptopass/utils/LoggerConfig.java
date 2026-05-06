package com.cryptopass.utils;

import java.io.IOException;
import java.util.logging.ConsoleHandler;
import java.util.logging.FileHandler;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogManager;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;

/**
 * Конфигурация логирования для приложения.
 * Настраивает файловое и консольное логирование с ротацией файлов.
 * Реализует форматирование сообщений с временными метками и уровнями.
 */
public class LoggerConfig {

    private static final Logger LOGGER = Logger.getLogger("CryptoPass");

    static {
        try {
            LogManager.getLogManager().reset();

            FileHandler fileHandler = new FileHandler("cryptopass.log", 1024 * 1024, 5, true);
            fileHandler.setLevel(Level.ALL);
            fileHandler.setFormatter(new SimpleFormatter() {
                @Override
                public String format(LogRecord record) {
                    return String.format("[%1$tY-%1$tm-%1$td %1$tH:%1$tM:%1$tS] [%2$s] [%3$s] %4$s%n",
                            record.getMillis(),
                            record.getLevel().getName(),
                            record.getSourceClassName() + "." + record.getSourceMethodName(),
                            record.getMessage()
                    );
                }
            });

            ConsoleHandler consoleHandler = new ConsoleHandler();
            consoleHandler.setLevel(Level.INFO);
            consoleHandler.setFormatter(new SimpleFormatter() {
                @Override
                public String format(LogRecord record) {
                    return String.format("[%1$tH:%1$tM:%1$tS] [%2$s] %3$s%n",
                            record.getMillis(),
                            record.getLevel().getName(),
                            record.getMessage()
                    );
                }
            });

            LOGGER.addHandler(fileHandler);
            LOGGER.addHandler(consoleHandler);
            LOGGER.setLevel(Level.ALL);
            LOGGER.setUseParentHandlers(false);

            LOGGER.info("Логирование инициализировано");

        } catch (IOException e) {
            System.err.println("Не удалось создать файл лога: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Возвращает настроенный логгер для указанного класса.
     *
     * @param clazz класс, для которого запрашивается логгер
     * @return настроенный экземпляр Logger
     */
    public static Logger getLogger(Class<?> clazz) {
        Logger logger = Logger.getLogger(clazz.getName());

        logger.setUseParentHandlers(false);
        for (Handler handler : LOGGER.getHandlers()) {
            logger.addHandler(handler);
        }
        logger.setLevel(Level.ALL);

        return logger;
    }

    /**
     * Корректно завершает работу системы логирования.
     * Закрывает все обработчики и сбрасывает буферы.
     */
    public static void shutdown() {
        for (Handler handler : LOGGER.getHandlers()) {
            handler.flush();
            handler.close();
        }
    }
}