<?php

declare(strict_types=1);

namespace G\Password\Tests\Validator;

use G\Password\Enum\CharacterSet;
use G\Password\Enum\ScoreLevel;
use G\Password\Exception\GenerationException;
use G\Password\Exception\ValidationException;
use G\Password\Generator\PasswordGenerator;
use G\Password\Validator\PasswordValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PasswordValidatorHardeningTest extends TestCase
{
    public function testVeryLongPasswordIsAnalysedQuickly(): void
    {
        $start = hrtime(true);
        $result = (new PasswordValidator())->validate(str_repeat('aB3$xyQ9', 125_000), ['max_length' => 64]);

        $this->assertLessThan(2.0, (hrtime(true) - $start) / 1e9);
        $this->assertFalse($result->isValid());
        $this->assertSame(1_000_000, $result->length());
    }

    public function testPasswordIsHiddenFromTheTraces(): void
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');

        try {
            (new PasswordValidator())->validate('MyS3cretPassw0rd', ['requirements' => ['symbols' => 1]]);
            $this->fail('An unknown requirement must be refused.');
        } catch (ValidationException $e) {
            $this->assertStringNotContainsString('MyS3cret', print_r($e->getTrace()[0]['args'] ?? [], true));
            $this->assertStringNotContainsString('MyS3cret', $e->getTraceAsString());
        } finally {
            ini_set('zend.exception_ignore_args', (string) $ignoreArgs);
        }
    }

    #[DataProvider('weakPasswords')]
    public function testPredictablePasswordIsNeverGood(string $password): void
    {
        $score = (new PasswordValidator())->validate($password, [])->score();

        $this->assertContains($score, [ScoreLevel::NONE, ScoreLevel::WEAK]);
    }

    /** @return array<string, array{string}> */
    public static function weakPasswords(): array
    {
        return [
            'repeated word' => ['passwordpasswordpassword'],
            'repeated complex block' => ['Password1!Password1!'],
            'two letters' => [str_repeat('ab', 50)],
            'QWERTY rows' => ['qwertyuiopasdfghjkl'],
            'AZERTY row' => ['AZERTYuiop!2'],
            'reversed row' => ['poiuytrewq'],
        ];
    }

    public function testNulByteIsRefused(): void
    {
        $this->assertFalse((new PasswordValidator())->validate("abQ\0dkfgZ9x!", [])->isValid());
    }

    public function testCrackTimeStaysFinite(): void
    {
        $password = '';
        for ($i = 0; $i < 2000; $i++) {
            $password .= chr(random_int(33, 126));
        }

        $this->assertFinite((new PasswordValidator())->validate($password, [])->crackTimeSeconds());
    }

    public function testExcludedCharactersMustBeUtf8(): void
    {
        $this->expectException(ValidationException::class);

        (new PasswordValidator())->validate('whatever', ['exclude' => "01\xE9"]);
    }

    public function testGeneratorRefusesInvalidExcludedCharacters(): void
    {
        $this->expectException(GenerationException::class);

        (new PasswordGenerator())->generate(['length' => 8, 'requirements' => ['digit' => 1], 'exclude' => "01\xE9"]);
    }

    public function testNoCharacterSetHasDuplicates(): void
    {
        foreach (CharacterSet::cases() as $set) {
            $this->assertSame(array_unique($set->characters()), $set->characters(), $set->name);
        }
    }

    #[DataProvider('ordinaryWords')]
    public function testOrdinaryWordsHoldingNeighbouringKeysAreAccepted(string $password): void
    {
        $result = (new PasswordValidator())->validate($password, []);

        $this->assertTrue($result->isValid());
        $this->assertSame(ScoreLevel::STRONG, $result->score());
    }

    /** @return array<string, array{string}> */
    public static function ordinaryWords(): array
    {
        return [
            'liberty' => ['Liberty-Canyon-Velvet-92'],
            'property' => ['My-Property-Cloud-Basin-7'],
            'Schwert' => ['Schwert#Wolke#Garten#58'],
            'Azerbaijan' => ['Azerbaijan.Folded.Lamp.31'],
        ];
    }

    #[DataProvider('longRepetitions')]
    public function testARepeatedBlockCountsOnceWhateverTheLength(string $password): void
    {
        $this->assertLessThan(40.0, (new PasswordValidator())->validate($password, [])->entropyBits());
    }

    /** @return array<string, array{string}> */
    public static function longRepetitions(): array
    {
        return [
            '2 letters, 400 characters' => [str_repeat('ab', 200)],
            '7 letters, 700 characters' => [str_repeat('abzdxfg', 100)],
            '8 letters, 4000 characters' => [str_repeat('password', 500)],
        ];
    }

    public function testRulesApplyToTheWholePassword(): void
    {
        $long = str_repeat('aB3$xyQ9', 512);
        $validator = new PasswordValidator();

        $this->assertTrue($validator->validate($long, ['exclude' => '#'])->isValid());
        $this->assertFalse($validator->validate($long . '#', ['exclude' => '#'])->isValid());
        $this->assertFalse($validator->validate(str_repeat('aB$x', 1024) . 'l', ['exclude_ambiguous' => true])->isValid());
        $this->assertTrue($validator->validate(str_repeat('aB$x', 1024) . '7', ['requirements' => ['digit' => 1]])->isValid());
    }

    public function testZeroCanBeExcluded(): void
    {
        $this->assertFalse((new PasswordValidator())->validate('Kx7#Yj!0Qm', ['exclude' => '0'])->isValid());
        $this->assertStringNotContainsString('0', (new PasswordGenerator())->generate(
            ['length' => 500, 'requirements' => ['digit' => 1], 'exclude' => '0']
        ));
    }
}
