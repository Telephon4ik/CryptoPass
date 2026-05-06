package com.cryptopass.password;

import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Проверщик сложности паролей.
 * Оценивает пароль по различным критериям: длина, разнообразие символов,
 * наличие повторений, последовательностей и распространённых паролей.
 * Возвращает оценку в процентах и предполагаемое время взлома.
 */
public class PasswordStrengthChecker {

    /**
     * Уровни сложности пароля.
     */
    public enum StrengthLevel {
        WEAK("Слабый", 0, 33),
        FAIR("Средний", 34, 66),
        GOOD("Хороший", 67, 85),
        EXCELLENT("Отличный", 86, 100);

        private final String name;
        private final int minScore;
        private final int maxScore;

        StrengthLevel(String name, int minScore, int maxScore) {
            this.name = name;
            this.minScore = minScore;
            this.maxScore = maxScore;
        }

        /**
         * Возвращает название уровня.
         *
         * @return название уровня
         */
        public String getName() { return name; }

        /**
         * Возвращает минимальную оценку для уровня.
         *
         * @return минимальная оценка
         */
        public int getMinScore() { return minScore; }

        /**
         * Возвращает максимальную оценку для уровня.
         *
         * @return максимальная оценка
         */
        public int getMaxScore() { return maxScore; }

        /**
         * Определяет уровень по числовой оценке.
         *
         * @param score числовая оценка
         * @return уровень сложности
         */
        public static StrengthLevel fromScore(int score) {
            for (StrengthLevel level : values()) {
                if (score >= level.minScore && score <= level.maxScore) {
                    return level;
                }
            }
            return WEAK;
        }

        /**
         * Проверяет, является ли уровень "Слабый".
         *
         * @return true если уровень WEAK
         */
        public boolean isWeak() {
            return this == WEAK;
        }
    }

    /**
     * Результат проверки сложности пароля.
     */
    public static class StrengthResult {
        private final int score;
        private final StrengthLevel level;
        private final Set<String> issues;
        private final Set<String> goodPoints;
        private final long estimatedCrackTime;

        public StrengthResult(int score, StrengthLevel level, Set<String> issues,
                              Set<String> goodPoints, long estimatedCrackTime) {
            this.score = score;
            this.level = level;
            this.issues = issues;
            this.goodPoints = goodPoints;
            this.estimatedCrackTime = estimatedCrackTime;
        }

        /**
         * Возвращает числовую оценку сложности.
         *
         * @return оценка от 0 до 100
         */
        public int getScore() { return score; }

        /**
         * Возвращает уровень сложности.
         *
         * @return уровень сложности
         */
        public StrengthLevel getLevel() { return level; }

        /**
         * Возвращает список проблем с паролем.
         *
         * @return набор проблем
         */
        public Set<String> getIssues() { return issues; }

        /**
         * Возвращает список достоинств пароля.
         *
         * @return набор достоинств
         */
        public Set<String> getGoodPoints() { return goodPoints; }

        /**
         * Возвращает предполагаемое время взлома в секундах.
         *
         * @return время взлома в секундах
         */
        public long getEstimatedCrackTime() { return estimatedCrackTime; }

        /**
         * Проверяет, является ли пароль слабым.
         *
         * @return true если пароль слабый
         */
        public boolean isWeak() {
            return level.isWeak();
        }

        /**
         * Возвращает отформатированное время взлома.
         *
         * @return строка с временем взлома
         */
        public String getFormattedCrackTime() {
            if (estimatedCrackTime < 60) {
                return estimatedCrackTime + " секунд";
            } else if (estimatedCrackTime < 3600) {
                return (estimatedCrackTime / 60) + " минут";
            } else if (estimatedCrackTime < 86400) {
                return (estimatedCrackTime / 3600) + " часов";
            } else if (estimatedCrackTime < 31536000) {
                return (estimatedCrackTime / 86400) + " дней";
            } else if (estimatedCrackTime < 3153600000L) {
                return (estimatedCrackTime / 31536000) + " лет";
            } else {
                return "> " + (estimatedCrackTime / 31536000) + " лет";
            }
        }
    }

    private static final Set<String> COMMON_PASSWORDS = Set.of(
            "password", "123456", "qwerty", "admin", "letmein", "welcome",
            "monkey", "dragon", "master", "football", "baseball", "superman"
    );

    private static final Set<String> COMMON_PATTERNS = Set.of(
            "qwerty", "12345", "asdfgh", "zxcvbn", "qweasd"
    );

    /**
     * Проверяет сложность пароля.
     *
     * @param password пароль для проверки
     * @return результат проверки
     */
    public StrengthResult checkStrength(String password) {
        Set<String> issues = new HashSet<>();
        Set<String> goodPoints = new HashSet<>();
        int score = 0;

        int length = password.length();
        if (length < 8) {
            issues.add("Пароль слишком короткий (менее 8 символов)");
            score += length * 2;
        } else if (length < 12) {
            score += length * 3;
            goodPoints.add("Длина пароля: " + length + " символов");
        } else if (length < 16) {
            score += length * 4;
            goodPoints.add("Хорошая длина пароля: " + length + " символов");
        } else {
            score += length * 5;
            goodPoints.add("Отличная длина пароля: " + length + " символов");
        }

        boolean hasLower = password.matches(".*[a-z].*");
        boolean hasUpper = password.matches(".*[A-Z].*");
        boolean hasDigit = password.matches(".*\\d.*");
        boolean hasSpecial = password.matches(".*[!@#$%^&*()_+\\-=\\[\\]{}|;:,.<>?].*");

        int charTypes = 0;
        if (hasLower) { charTypes++; score += 10; }
        if (hasUpper) { charTypes++; score += 15; }
        if (hasDigit) { charTypes++; score += 10; }
        if (hasSpecial) { charTypes++; score += 20; goodPoints.add("Используются специальные символы"); }

        if (charTypes >= 3) {
            goodPoints.add("Используются " + charTypes + " типа символов");
        }

        if (!hasLower) issues.add("Нет строчных букв");
        if (!hasUpper) issues.add("Нет заглавных букв");
        if (!hasDigit) issues.add("Нет цифр");
        if (!hasSpecial) issues.add("Нет специальных символов");

        if (hasRepeatingChars(password)) {
            issues.add("Содержит повторяющиеся символы");
            score -= 10;
        }

        if (hasSequentialChars(password)) {
            issues.add("Содержит последовательные символы (123, abc)");
            score -= 15;
        }

        String lowerPassword = password.toLowerCase();
        for (String common : COMMON_PASSWORDS) {
            if (lowerPassword.contains(common)) {
                issues.add("Содержит распространённый пароль: " + common);
                score -= 20;
                break;
            }
        }

        for (String pattern : COMMON_PATTERNS) {
            if (lowerPassword.contains(pattern)) {
                issues.add("Содержит простой шаблон клавиатуры");
                score -= 15;
                break;
            }
        }

        Pattern datePattern = Pattern.compile("\\d{2}[./-]\\d{2}[./-]\\d{4}|\\d{4}[./-]\\d{2}[./-]\\d{2}");
        if (datePattern.matcher(password).find()) {
            issues.add("Возможно содержит дату (легко угадать)");
            score -= 15;
        }

        if (charTypes == 4) {
            score += 20;
            goodPoints.add("Используются все типы символов");
        }

        if (length >= 16 && charTypes >= 3) {
            score += 25;
            goodPoints.add("Отличная комбинация длины и разнообразия");
        }

        long crackTime = estimateCrackTime(length, charTypes, hasSpecial);

        score = Math.min(100, Math.max(0, score));

        StrengthLevel level = StrengthLevel.fromScore(score);

        return new StrengthResult(score, level, issues, goodPoints, crackTime);
    }

    /**
     * Проверяет наличие повторяющихся символов.
     *
     * @param password пароль
     * @return true если есть повторения
     */
    private boolean hasRepeatingChars(String password) {
        for (int i = 0; i < password.length() - 2; i++) {
            if (password.charAt(i) == password.charAt(i + 1) &&
                    password.charAt(i) == password.charAt(i + 2)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Проверяет наличие последовательных символов.
     *
     * @param password пароль
     * @return true если есть последовательности
     */
    private boolean hasSequentialChars(String password) {
        String lower = password.toLowerCase();

        for (int i = 0; i < lower.length() - 2; i++) {
            char c1 = lower.charAt(i);
            char c2 = lower.charAt(i + 1);
            char c3 = lower.charAt(i + 2);

            if (Character.isDigit(c1) && Character.isDigit(c2) && Character.isDigit(c3)) {
                if (c2 == c1 + 1 && c3 == c2 + 1) return true;
                if (c2 == c1 - 1 && c3 == c2 - 1) return true;
            }

            if (Character.isLetter(c1) && Character.isLetter(c2) && Character.isLetter(c3)) {
                if (c2 == c1 + 1 && c3 == c2 + 1) return true;
                if (c2 == c1 - 1 && c3 == c2 - 1) return true;
            }
        }
        return false;
    }

    /**
     * Оценивает время взлома пароля.
     *
     * @param length длина пароля
     * @param charTypes количество типов символов
     * @param hasSpecial наличие специальных символов
     * @return время в секундах
     */
    private long estimateCrackTime(int length, int charTypes, boolean hasSpecial) {
        double entropy;

        if (charTypes == 1) entropy = Math.pow(26, length);
        else if (charTypes == 2) entropy = Math.pow(52, length);
        else if (charTypes == 3) entropy = Math.pow(62, length);
        else entropy = Math.pow(94, length);

        return (long)(entropy / 1_000_000_000.0);
    }
}