<?php

declare(strict_types=1);

namespace G\Password\Support;

/**
 * Simple pattern detection for sequences and repeats.
 */
final class PatternDetector
{
    /** Keyboard rows (QWERTY and AZERTY) */
    private const array KEYBOARD_ROWS = [
        'qwertyuiop',
        'asdfghjkl',
        'zxcvbnm',
        'azertyuiop',
        'qsdfghjklm',
        'wxcvbn',
        '1234567890',
    ];

    /** Shorter runs are found in ordinary words: "liberty" holds "erty" */
    private const int MIN_KEYBOARD_RUN = 5;
    private const int KEPT_KEYS = 2;

    /**
     * Detects if password contains a straight sequence of length >= $minRun,
     * increasing ("abcd", "1234") or decreasing ("dcba", "4321").
     */
    public static function hasSequence(#[\SensitiveParameter] string $password, int $minRun = 4): bool
    {
        $chars = preg_split('//u', $password, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $run = 1;
        $direction = 0;
        for ($i = 1; $i < count($chars); $i++) {
            // Code points, not bytes: accented letters are multi-byte.
            $step = mb_ord($chars[$i], 'UTF-8') - mb_ord($chars[$i - 1], 'UTF-8');
            if (abs($step) !== 1) {
                $run = 1;
                $direction = 0;
                continue;
            }
            $run = $step === $direction ? $run + 1 : 2;
            $direction = $step;
            if ($run >= $minRun) {
                return true;
            }
        }
        return false;
    }

    /**
     * Detects a repeated single character run of length >= $minRepeat.
     */
    public static function hasRepeatingRun(#[\SensitiveParameter] string $password, int $minRepeat = 4): bool
    {
        if ($password === '') {
            return false;
        }
        $chars = preg_split('//u', $password, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $run = 1;
        for ($i = 1; $i < count($chars); $i++) {
            if ($chars[$i] === $chars[$i - 1]) {
                $run++;
                if ($run >= $minRepeat) {
                    return true;
                }
            } else {
                $run = 1;
            }
        }
        return false;
    }

    /**
     * Reduces every repeated block to a single one: "passwordpassword" is no stronger than "password".
     */
    public static function collapseRepeatedBlocks(#[\SensitiveParameter] string $password): string
    {
        return preg_replace('/(.{2,}?)\1+/us', '$1', $password) ?? $password;
    }

    /**
     * Reduces neighbouring keys to the first two: "qwertyuiop" is a single choice, not ten.
     */
    public static function collapseKeyboardRuns(#[\SensitiveParameter] string $password): string
    {
        foreach (self::KEYBOARD_ROWS as $row) {
            foreach ([$row, strrev($row)] as $keys) {
                for ($length = strlen($keys); $length >= self::MIN_KEYBOARD_RUN; $length--) {
                    for ($i = 0; $i + $length <= strlen($keys); $i++) {
                        $run = substr($keys, $i, $length);
                        $password = str_ireplace($run, substr($run, 0, self::KEPT_KEYS), $password);
                    }
                }
            }
        }

        return $password;
    }
}
