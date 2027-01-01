<?php

namespace Lcobucci\JWT;

use PHPUnit\Framework\Assert;
use ReflectionClass;

/**
 * Checks values of attributes that are not public (PHPUnit 9 has no such assertions anymore)
 */
trait AttributeAssertions
{
    private static function valueOfAttribute($name, $object)
    {
        $class = new ReflectionClass($object);

        while (! $class->hasProperty($name)) {
            $class = $class->getParentClass();
        }

        $property = $class->getProperty($name);

        if (PHP_VERSION_ID < 80100) {
            $property->setAccessible(true);
        }

        return $property->getValue($object);
    }

    public static function assertAttributeEquals($expected, $name, $object)
    {
        Assert::assertEquals($expected, self::valueOfAttribute($name, $object));
    }

    public static function assertAttributeSame($expected, $name, $object)
    {
        Assert::assertSame($expected, self::valueOfAttribute($name, $object));
    }

    public static function assertAttributeInstanceOf($expected, $name, $object)
    {
        Assert::assertInstanceOf($expected, self::valueOfAttribute($name, $object));
    }
}
