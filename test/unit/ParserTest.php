<?php
/**
 * This file is part of Lcobucci\JWT, a simple library to handle JWT and JWS
 *
 * @license http://opensource.org/licenses/BSD-3-Clause BSD-3-Clause
 */

namespace Lcobucci\JWT;

use Lcobucci\JWT\Claim\EqualsTo;
use Lcobucci\JWT\Parsing\Decoder;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use RuntimeException;

/**
 * @author Luís Otávio Cobucci Oblonczyk <lcobucci@gmail.com>
 * @since 0.1.0
 *
 * @covers \Lcobucci\JWT\Token\DataSet
 * @covers \Lcobucci\JWT\Token\InvalidTokenStructure
 * @covers \Lcobucci\JWT\Token\UnsupportedHeaderFound
 * @covers \Lcobucci\JWT\Signature
 */
class ParserTest extends \PHPUnit\Framework\TestCase
{
    use AttributeAssertions;

    /**
     * @var Decoder|\PHPUnit\Framework\MockObject\MockObject
     */
    protected $decoder;

    /**
     * {@inheritdoc}
     */
    protected function setUp(): void
    {
        $this->decoder = $this->createMock(Decoder::class);
    }

    /**
     * @return Parser
     */
    private function createParser()
    {
        return new Parser($this->decoder);
    }

    /**
     * @test
     *
     * @covers Lcobucci\JWT\Parser::__construct
     */
    public function constructMustConfigureTheAttributes()
    {
        $parser = $this->createParser();

        $this->assertAttributeSame($this->decoder, 'decoder', $parser);
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     */
    public function parseMustRaiseExceptionWhenJWSIsNotAString()
    {
        $this->expectException(\InvalidArgumentException::class);

        $parser = $this->createParser();
        $parser->parse(['asdasd']);
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     */
    public function parseMustRaiseExceptionWhenJWSDontHaveThreeParts()
    {
        $this->expectException(\InvalidArgumentException::class);

        $parser = $this->createParser();
        $parser->parse('');
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     */
    public function parseMustRaiseExceptionWhenTokenHasMoreThanThreeParts()
    {
        $this->decoder->expects($this->never())->method($this->anything());

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessage('The JWT string must have two dots');

        $parser->parse('a.b.c.d');
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     */
    public function parseMustNotAllocateMemoryForEachExtraSeparator()
    {
        $this->decoder->expects($this->never())->method($this->anything());

        $parser = $this->createParser();
        $length = 2000000;
        $jwt    = str_repeat('.', $length);
        $peak   = memory_get_peak_usage();

        try {
            $parser->parse($jwt);
            $this->fail('The token should have been rejected');
        } catch (InvalidTokenStructure $exception) {
            $this->assertLessThan(4 * $length, memory_get_peak_usage() - $peak);
        }
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     * @covers Lcobucci\JWT\Parser::parseHeader
     */
    public function parseMustRaiseExceptionWhenHeaderCannotBeDecoded()
    {
        $this->expectException(\RuntimeException::class);

        $this->decoder->expects($this->any())
                      ->method('jsonDecode')
                      ->willThrowException(new RuntimeException());

        $parser = $this->createParser();
        $parser->parse('asdfad.asdfasdf.');
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     * @covers Lcobucci\JWT\Parser::parseHeader
     */
    public function parseMustRaiseExceptionWhenHeaderIsFromAnEncryptedToken()
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->decoder->expects($this->any())
                      ->method('jsonDecode')
                      ->willReturn(['enc' => 'AAA']);

        $parser = $this->createParser();
        $parser->parse('a.a.');
    }

    /**
     * @test
     * @dataProvider criticalHeaders
     *
     * @uses Lcobucci\JWT\Parser::__construct
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     * @covers Lcobucci\JWT\Parser::parseHeader
     * @covers Lcobucci\JWT\Token\UnsupportedHeaderFound
     */
    public function parseMustRaiseExceptionWhenHeaderHasCriticalExtensions($critical)
    {
        $this->decoder->expects($this->any())
                      ->method('jsonDecode')
                      ->willReturn(['typ' => 'JWT', 'crit' => $critical, 'urn:example:bound-to' => 'device-1']);

        $parser = $this->createParser();

        $this->expectException(UnsupportedHeaderFound::class);
        $this->expectExceptionMessage('Critical header extensions are not supported');

        $parser->parse('a.a.');
    }

    /** @return iterable<string, array{mixed}> */
    public function criticalHeaders()
    {
        yield 'unknown extension' => [['urn:example:bound-to']];
        yield 'extension absent from the header' => [['urn:example:missing']];
        yield 'empty list' => [[]];
        yield 'not a list' => ['urn:example:bound-to'];
        yield 'null' => [null];
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     * @uses Lcobucci\JWT\Token
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     * @covers Lcobucci\JWT\Parser::parseHeader
     * @covers Lcobucci\JWT\Parser::parseClaims
     * @covers Lcobucci\JWT\Parser::parseSignature
     * @covers Lcobucci\JWT\Parser::convertItems
     * @covers \Lcobucci\JWT\Claim\Factory
     * @covers \Lcobucci\JWT\Claim\Basic
     * @covers \Lcobucci\JWT\Claim\EqualsTo
     *
     */
    public function parseMustReturnANonSignedTokenWhenSignatureIsNotInformed()
    {
        $this->decoder->expects($this->exactly(2))
                      ->method('jsonDecode')
                      ->willReturnOnConsecutiveCalls(['typ' => 'JWT', 'alg' => 'none'], ['aud' => 'test']);

        $parser = $this->createParser();
        $token = $parser->parse('a.a.');

        $this->assertEquals(['typ' => 'JWT', 'alg' => 'none'], $token->getHeaders());
        $this->assertEquals(['aud' => new EqualsTo('aud', 'test')], $token->getClaims());
        $this->assertEquals(Signature::fromEmptyData(), $token->signature());
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     * @uses Lcobucci\JWT\Token
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     * @covers Lcobucci\JWT\Parser::parseHeader
     * @covers Lcobucci\JWT\Parser::parseClaims
     * @covers Lcobucci\JWT\Parser::parseSignature
     * @covers Lcobucci\JWT\Parser::convertItems
     * @covers \Lcobucci\JWT\Claim\Factory
     * @covers \Lcobucci\JWT\Claim\Basic
     * @covers \Lcobucci\JWT\Claim\EqualsTo
     */
    public function parseShouldReplicateClaimValueOnHeaderWhenNeeded()
    {
        $this->decoder->expects($this->exactly(2))
                      ->method('jsonDecode')
                      ->willReturnOnConsecutiveCalls(['typ' => 'JWT', 'alg' => 'none', 'aud' => 'test'], ['aud' => 'test']);

        $parser = $this->createParser();
        $token = $parser->parse('a.a.');

        $this->assertEquals(
            ['typ' => 'JWT', 'alg' => 'none', 'aud' => new EqualsTo('aud', 'test')],
            $token->getHeaders()
        );

        $this->assertEquals(['aud' => new EqualsTo('aud', 'test')], $token->getClaims());
        $this->assertEquals(Signature::fromEmptyData(), $token->signature());
    }

    /**
     * @test
     *
     * @uses Lcobucci\JWT\Parser::__construct
     * @uses Lcobucci\JWT\Token
     * @uses Lcobucci\JWT\Signature
     *
     * @covers Lcobucci\JWT\Parser::parse
     * @covers Lcobucci\JWT\Parser::splitJwt
     * @covers Lcobucci\JWT\Parser::parseHeader
     * @covers Lcobucci\JWT\Parser::parseClaims
     * @covers Lcobucci\JWT\Parser::parseSignature
     * @covers Lcobucci\JWT\Parser::convertItems
     * @covers \Lcobucci\JWT\Claim\Factory
     * @covers \Lcobucci\JWT\Claim\Basic
     * @covers \Lcobucci\JWT\Claim\EqualsTo
     */
    public function parseMustReturnASignedTokenWhenSignatureIsInformed()
    {
        $this->decoder->expects($this->exactly(2))
                      ->method('jsonDecode')
                      ->willReturnOnConsecutiveCalls(['typ' => 'JWT', 'alg' => 'HS256'], ['aud' => 'test']);

        $this->decoder->expects($this->exactly(3))
                      ->method('base64UrlDecode')
                      ->willReturnOnConsecutiveCalls('a_dec', 'b_dec', 'aaa');

        $parser = $this->createParser();
        $token = $parser->parse('a.a.a');

        $this->assertEquals(['typ' => 'JWT', 'alg' => 'HS256'], $token->getHeaders());
        $this->assertEquals(['aud' => new EqualsTo('aud', 'test')], $token->getClaims());
        $this->assertEquals(new Signature('aaa', 'a'), $token->signature());
    }
}
