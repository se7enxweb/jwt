# JWT

> **se7enxweb/jwt** is a maintained fork of the `lcobucci/jwt` 4.3 line. It keeps PHP 7.4 to 8.5
> support for projects that cannot move to `lcobucci/jwt` 5.x (which needs PHP 8.2), and carries
> the security fixes of later upstream releases backported to 4.3. The package provides
> `lcobucci/jwt` at its own version, so libraries that require `lcobucci/jwt` `^4.0` accept it.
> Composer does not warn you about a new advisory for `lcobucci/jwt` when you use this package:
>
> ```shell
> composer require se7enxweb/jwt:~4.3.3
> ```
>
> Fixes per release are listed on the [releases page](https://github.com/se7enxweb/jwt/releases).
[![Gitter]](https://gitter.im/lcobucci/jwt?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge)
[![Total Downloads]](https://packagist.org/packages/lcobucci/jwt)
[![Latest Stable Version]](https://packagist.org/packages/lcobucci/jwt)
[![Unstable Version]](https://packagist.org/packages/lcobucci/jwt)

[![Build Status]](https://github.com/lcobucci/jwt/actions?query=workflow%3A%22PHPUnit%20Tests%22+branch%3A4.1.x)
[![Code Coverage]](https://codecov.io/gh/lcobucci/jwt)

A simple library to work with JSON Web Token and JSON Web Signature based on the [RFC 7519](https://tools.ietf.org/html/rfc7519).

## Installation

Package is available on [Packagist](https://packagist.org/packages/lcobucci/jwt),
you can install it using [Composer](https://getcomposer.org).

```shell
composer require lcobucci/jwt
```

## Documentation

The documentation is available at <https://lcobucci-jwt.readthedocs.io/en/latest/>.

## Supported by Auth0 ![auth0](http://passportjs.org/images/supported_logo.svg)

If you want to add secure token based authentication to your PHP projects, feel
free to check out Auth0's PHP SDK and free plan at
[auth0.com/developers](https://auth0.com/developers?utm_source=GHsponsor&utm_medium=GHsponsor&utm_campaign=jwt-php&utm_content=auth).

[Gitter]: https://img.shields.io/badge/GITTER-JOIN%20CHAT%20%E2%86%92-brightgreen.svg?style=flat-square
[Total Downloads]: https://img.shields.io/packagist/dt/lcobucci/jwt.svg?style=flat-square
[Latest Stable Version]: https://img.shields.io/packagist/v/lcobucci/jwt.svg?style=flat-square
[Unstable Version]: https://img.shields.io/packagist/vpre/lcobucci/jwt.svg?style=flat-square
[Build Status]: https://img.shields.io/github/workflow/status/lcobucci/jwt/PHPUnit%20tests/4.1.x?style=flat-square
[Code Coverage]: https://codecov.io/gh/lcobucci/jwt/branch/4.1.x/graph/badge.svg
