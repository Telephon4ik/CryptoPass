package com.cryptopass.password;

import java.security.SecureRandom;
import java.util.logging.Logger;

/**
 * Генератор случайных паролей.
 * Позволяет настраивать длину пароля, наборы символов
 * и исключать неоднозначные символы.
 */
public class PasswordGenerator {
    private static final Logger LOGGER = Logger.getLogger(PasswordGenerator.class.getName());
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final String LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String SPECIAL = "!@#$%^&*()_+-=[]{}|;:,.<>?";
    private static final String AMBIGUOUS = "il1Lo0O";

    /**
     * Класс опций генерации пароля.
     */
    public static class PasswordOptions {
        private int length = 16;
        private boolean useLowercase = true;
        private boolean useUppercase = true;
        private boolean useDigits = true;
        private boolean useSpecial = true;
        private boolean avoidAmbiguous = false;

        public PasswordOptions() {}

        /**
         * Возвращает длину пароля.
         *
         * @return длина пароля
         */
        public int getLength() { return length; }

        /**
         * Устанавливает длину пароля.
         *
         * @param length длина пароля
         */
        public void setLength(int length) { this.length = length; }

        /**
         * Проверяет, использовать ли строчные буквы.
         *
         * @return true если использовать
         */
        public boolean isUseLowercase() { return useLowercase; }

        /**
         * Устанавливает использование строчных букв.
         *
         * @param useLowercase true для использования
         */
        public void setUseLowercase(boolean useLowercase) { this.useLowercase = useLowercase; }

        /**
         * Проверяет, использовать ли заглавные буквы.
         *
         * @return true если использовать
         */
        public boolean isUseUppercase() { return useUppercase; }

        /**
         * Устанавливает использование заглавных букв.
         *
         * @param useUppercase true для использования
         */
        public void setUseUppercase(boolean useUppercase) { this.useUppercase = useUppercase; }

        /**
         * Проверяет, использовать ли цифры.
         *
         * @return true если использовать
         */
        public boolean isUseDigits() { return useDigits; }

        /**
         * Устанавливает использование цифр.
         *
         * @param useDigits true для использования
         */
        public void setUseDigits(boolean useDigits) { this.useDigits = useDigits; }

        /**
         * Проверяет, использовать ли специальные символы.
         *
         * @return true если использовать
         */
        public boolean isUseSpecial() { return useSpecial; }

        /**
         * Устанавливает использование специальных символов.
         *
         * @param useSpecial true для использования
         */
        public void setUseSpecial(boolean useSpecial) { this.useSpecial = useSpecial; }

        /**
         * Проверяет, исключать ли неоднозначные символы.
         *
         * @return true если исключать
         */
        public boolean isAvoidAmbiguous() { return avoidAmbiguous; }

        /**
         * Устанавливает исключение неоднозначных символов.
         *
         * @param avoidAmbiguous true для исключения
         */
        public void setAvoidAmbiguous(boolean avoidAmbiguous) { this.avoidAmbiguous = avoidAmbiguous; }

        /**
         * Проверяет, выбран ли хотя бы один набор символов.
         *
         * @return true если выбран хотя бы один набор
         */
        public boolean hasAnyCharacterSet() {
            return useLowercase || useUppercase || useDigits || useSpecial;
        }
    }

    /**
     * Генерирует пароль на основе указанных опций.
     *
     * @param options опции генерации
     * @return сгенерированный пароль
     * @throws IllegalArgumentException если не выбран ни один набор символов
     */
    public String generatePassword(PasswordOptions options) {
        if (!options.hasAnyCharacterSet()) {
            throw new IllegalArgumentException("Должен быть выбран хотя бы один набор символов");
        }

        StringBuilder characterPool = new StringBuilder();

        if (options.isUseLowercase()) {
            characterPool.append(LOWERCASE);
        }
        if (options.isUseUppercase()) {
            characterPool.append(UPPERCASE);
        }
        if (options.isUseDigits()) {
            characterPool.append(DIGITS);
        }
        if (options.isUseSpecial()) {
            characterPool.append(SPECIAL);
        }

        String pool = characterPool.toString();

        if (options.isAvoidAmbiguous()) {
            for (char c : AMBIGUOUS.toCharArray()) {
                pool = pool.replace(String.valueOf(c), "");
            }
        }

        StringBuilder password = new StringBuilder(options.getLength());

        for (int i = 0; i < options.getLength(); i++) {
            int randomIndex = RANDOM.nextInt(pool.length());
            password.append(pool.charAt(randomIndex));
        }

        String shuffled = shuffleString(password.toString());

        LOGGER.fine("Сгенерирован пароль длиной " + options.getLength() + " символов");
        return shuffled;
    }

    /**
     * Перемешивает символы строки в случайном порядке.
     *
     * @param input исходная строка
     * @return перемешанная строка
     */
    private String shuffleString(String input) {
        char[] characters = input.toCharArray();
        for (int i = characters.length - 1; i > 0; i--) {
            int j = RANDOM.nextInt(i + 1);
            char temp = characters[i];
            characters[i] = characters[j];
            characters[j] = temp;
        }
        return new String(characters);
    }

    /**
     * Проверяет, соответствует ли пароль указанным требованиям.
     *
     * @param password пароль для проверки
     * @param options требования к паролю
     * @return true если пароль соответствует требованиям
     */
    public boolean validatePasswordRequirements(String password, PasswordOptions options) {
        if (password.length() != options.getLength()) {
            return false;
        }

        boolean hasLower = !options.isUseLowercase() || password.matches(".*[a-z].*");
        boolean hasUpper = !options.isUseUppercase() || password.matches(".*[A-Z].*");
        boolean hasDigit = !options.isUseDigits() || password.matches(".*\\d.*");
        boolean hasSpecial = !options.isUseSpecial() || password.matches(".*[!@#$%^&*()_+\\-=\\[\\]{}|;:,.<>?].*");

        return hasLower && hasUpper && hasDigit && hasSpecial;
    }
}