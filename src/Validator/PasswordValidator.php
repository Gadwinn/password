<?php

declare(strict_types=1);

namespace G\Password\Validator;

use G\Password\Enum\CharacterSet;
use G\Password\Enum\IssueType;
use G\Password\Enum\ScoreLevel;
use G\Password\Exception\ValidationException;
use G\Password\Model\ValidationIssue;
use G\Password\Model\ValidationResult;
use G\Password\Model\ValidationRules;
use G\Password\Support\Entropy;
use G\Password\Support\PatternDetector;

/**
 * Validates passwords against a set of rules producing a rich result object.
 */
final class PasswordValidator
{
    private const float ENTROPY_FAIR = 40.0;
    private const float ENTROPY_GOOD = 60.0;
    private const float ENTROPY_STRONG = 80.0;

    /** Characters searched for patterns at most: the length is chosen by the client */
    private const int ANALYSED_LENGTH = 4096;

    private const array CHARACTER_SETS = [
        'lower' => CharacterSet::LOWER,
        'upper' => CharacterSet::UPPER,
        'digit' => CharacterSet::DIGIT,
        'symbol' => CharacterSet::SYMBOL_BASIC,
        'symbol_extended' => CharacterSet::SYMBOL_EXTENDED,
        'accented_lower' => CharacterSet::ACCENTED_LOWER,
        'accented_upper' => CharacterSet::ACCENTED_UPPER,
    ];
    /**
     * Validate a password with the provided rules array.
     *
     * @param array{
     *   min_length?:int,
     *   max_length?:int,
     *   requirements?:array<string,int>,
     *   exclude_ambiguous?:bool,
     *   blacklist?:string[],
     *   exclude?:string,
     *   attempts_per_second?:float
     * } $rules
     */
    public function validate(#[\SensitiveParameter] string $password, array $rules): ValidationResult
    {
        $r = ValidationRules::fromArray($rules);
        $length = self::utf8Length($password);

        $issues = [];

        if ($length < $r->minLength()) {
            $issues[] = new ValidationIssue(
                IssueType::LENGTH,
                'Password shorter than minimum length.',
                ['min' => $r->minLength(), 'length' => $length]
            );
        }
        if ($r->maxLength() !== 0 && $length > $r->maxLength()) {
            $issues[] = new ValidationIssue(
                IssueType::LENGTH,
                'Password longer than maximum length.',
                ['max' => $r->maxLength(), 'length' => $length]
            );
        }

        // password_hash() with bcrypt throws on a NUL byte.
        if (str_contains($password, "\0")) {
            $issues[] = new ValidationIssue(IssueType::BLACKLIST, 'Password contains a NUL byte.');
        }

        // The rules apply to the whole password, the search for patterns to its start.
        $valid = $length > 0 ? $password : '';
        $analysed = mb_substr($valid, 0, self::ANALYSED_LENGTH, 'UTF-8');
        $counts = self::countBySet($valid);
        // Required sets.
        foreach ($r->requirements() as $key => $min) {
            $min = (int)$min;
            if ($min <= 0) {
                continue;
            }
            if (!array_key_exists($key, $counts)) {
                throw new ValidationException('Unknown requirement key: ' . $key);
            }
            if ($counts[$key] < $min) {
                $issues[] = new ValidationIssue(
                    IssueType::REQUIRED_SET_MISSING,
                    'Requirement not met for ' . $key,
                    ['required' => $min, 'found' => $counts[$key]]
                );
            }
        }

        // Ambiguous characters.
        if ($r->excludeAmbiguous()) {
            $ambiguousFound = self::present(CharacterSet::ambiguousCharacters(), $valid);
            if (!empty($ambiguousFound)) {
                $issues[] = new ValidationIssue(
                    IssueType::AMBIGUOUS_PRESENT,
                    'Ambiguous characters present.',
                    ['characters' => array_values(array_unique($ambiguousFound))]
                );
            }
        }

        // Blacklist.
        if (in_array($password, $r->blacklist(), true)) {
            $issues[] = new ValidationIssue(IssueType::BLACKLIST, 'Password is blacklisted.');
        }

        // Excluded characters.
        if ($r->excludedCharacters()) {
            $excludedPresent = self::present($r->excludedCharacters(), $valid);
            if (!empty($excludedPresent)) {
                $issues[] = new ValidationIssue(
                    IssueType::BLACKLIST,
                    'Password contains excluded characters.',
                    ['characters' => array_values(array_unique($excludedPresent))]
                );
            }
        }

        // Patterns.
        $hasRepeat = PatternDetector::hasRepeatingRun($analysed);
        $hasSequence = PatternDetector::hasSequence($analysed);

        if ($hasRepeat) {
            $issues[] = new ValidationIssue(IssueType::REPEAT_PATTERN, 'Repeating character run detected.');
        }
        if ($hasSequence) {
            $issues[] = new ValidationIssue(IssueType::SEQUENCE_PATTERN, 'Sequential pattern detected.');
        }

        // Entropy & scoring.
        $alphabetSize = self::estimateAlphabetSize($counts);

        // Theoretical entropy (if password was random from alphabet)
        $entropyTheoretical = Entropy::bits($length, $alphabetSize);

        // Estimated real entropy (Shannon + pattern penalties)
        $entropyEstimated = Entropy::estimatedEntropy($analysed, $alphabetSize, $hasRepeat, $hasSequence);

        // Use estimated entropy for scoring and validation
        $score = self::scoreFromEntropy($entropyEstimated, $issues);
        if ($entropyEstimated < self::ENTROPY_FAIR) {
            $issues[] = new ValidationIssue(
                IssueType::ENTROPY_LOW,
                'Entropy below recommended threshold.',
                ['bits' => $entropyEstimated, 'theoretical' => $entropyTheoretical]
            );
        }
        $crackSeconds = self::estimateCrackTime($entropyEstimated, $r->attemptsPerSecond());

        $isValid = empty(array_filter($issues, fn(ValidationIssue $i) => $i->type !== IssueType::ENTROPY_LOW));
        $final = new ValidationResult($isValid, $score, $entropyEstimated, $entropyTheoretical, $crackSeconds, $length);
        $final->setCounts($counts);
        foreach ($issues as $issue) {
            $final->addIssue($issue);
        }
        return $final;
    }

    /**
     * Length in characters; 0 when the input is not valid UTF-8.
     */
    private static function utf8Length(#[\SensitiveParameter] string $input): int
    {
        return mb_check_encoding($input, 'UTF-8') ? mb_strlen($input, 'UTF-8') : 0;
    }

    /**
     * @param string[] $chars
     * @return string[] Those found in the password
     */
    private static function present(array $chars, #[\SensitiveParameter] string $password): array
    {
        return array_filter($chars, static fn (string $char): bool => str_contains($password, $char));
    }

    /**
     * @return array<string,int>
     */
    private static function countBySet(#[\SensitiveParameter] string $password): array
    {
        $counts = array_fill_keys(array_keys(self::CHARACTER_SETS), 0);
        foreach (self::CHARACTER_SETS as $key => $set) {
            foreach ($set->characters() as $char) {
                $counts[$key] += substr_count($password, $char);
            }
        }

        return $counts;
    }

    /**
     * Estimate alphabet size from counts (union of sets used).
     * @param array<string,int> $counts
     */
    private static function estimateAlphabetSize(array $counts): int
    {
        $size = 0;
        foreach (self::CHARACTER_SETS as $key => $set) {
            if ($counts[$key] > 0) {
                $size += count($set->characters());
            }
        }
        return max($size, 1);
    }

    /**
     * Crack time estimation using entropy: assume attempts per second => 2^(bits-1)/attemptsPerSecond average.
     */
    private static function estimateCrackTime(float $entropyBits, float $attemptsPerSecond): float
    {
        if ($entropyBits <= 0.0 || $attemptsPerSecond <= 0.0) {
            return 0.0;
        }
        // Half of the 2^bits possibilities are tried on average.
        // Beyond the float range, stay finite: INF cannot be encoded in JSON.
        return min(exp(($entropyBits - 1) * M_LN2) / $attemptsPerSecond, PHP_FLOAT_MAX);
    }

    /**
     * Score mapping based on entropy and presence of severe issues
     * (excluding low entropy itself which is informational).
     * @param ValidationIssue[] $issues
     */
    private static function scoreFromEntropy(float $bits, array $issues): ScoreLevel
    {
        $severe = array_filter($issues, fn(ValidationIssue $i) => $i->type !== IssueType::ENTROPY_LOW);
        if (!empty($severe)) {
            return ScoreLevel::NONE;
        }
        if ($bits < self::ENTROPY_FAIR) {
            return ScoreLevel::WEAK;
        }
        if ($bits < self::ENTROPY_GOOD) {
            return ScoreLevel::FAIR;
        }
        if ($bits < self::ENTROPY_STRONG) {
            return ScoreLevel::GOOD;
        }
        return ScoreLevel::STRONG;
    }
}
