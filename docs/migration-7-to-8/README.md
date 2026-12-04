# Migrating from 7.x to 8.0.0

Version 8.0.0 removes code deprecated in 7.2.x and fixes several unsafe defaults. It requires Spring Boot 4.2.x (Spring Framework 7.1, Spring Security 7.2). See also the [CHANGELOG](../../CHANGELOG.md).

Pick the guides which match how your application uses the library:

| | Properties only | Programmatic |
|---|---|---|
| **Server** (`jwt-server`: web, WebFlux, gRPC) | [server-properties.md](server-properties.md) | [server-programmatic.md](server-programmatic.md) |
| **Client** (`jwt-client`: generic, Auth0, Keycloak) | [client-properties.md](client-properties.md) | [client-programmatic.md](client-programmatic.md) |

 * *Properties only*: the application is configured with `application.yml` / `application.properties` and does not define beans or call library classes itself.
 * *Programmatic*: the application defines beans, builders or subclasses of library classes. Read the properties guide as well; the properties guide covers everything visible without code.

Tests using `jwt-test` (non-Spring and Spring): [test.md](test.md).

## Startup failures
A server application fails at startup until each of these is fixed. See [server-properties.md](server-properties.md#startup-fails-unless-you-change-the-properties) and [server-programmatic.md](server-programmatic.md):

 * `entur.jwt.claims.audiences` is missing.
 * There is a `JwtDecoder` bean, including the one Spring Boot creates from `spring.security.oauth2.resourceserver.jwt.*`.
 * Two enabled tenants have the same issuer.
 * An MDC mapping has no `from` or `to`.
 * gRPC: Spring Boot enables servlet gRPC.
 * Web or WebFlux: the application defines its own `SecurityFilterChain` (web) or `SecurityWebFilterChain` (WebFlux) bean.

A client application fails at startup if the same client name is used for more than one client type. See [client-properties.md](client-properties.md#client-names-must-be-unique-across-client-types).

## Access changes without an error
These changes do not fail at startup, but change who can call your application:

 * `jwt-client-spring` no longer brings in Spring Security. A servlet application which got Spring Boot's default security only through it is now open. See [client-properties.md](client-properties.md#dependencies-spring-security-is-no-longer-included).
 * gRPC now follows `entur.jwt.enabled` and `entur.authorization.enabled` like web and WebFlux. In 7.x, gRPC ignored `entur.authorization.enabled`, and `entur.jwt.enabled=false` switched off its protection. See the tables below.
 * gRPC permit-all entries with the same service name are now merged. Previously only the methods of the last entry were permit-all; now the methods of all entries are open to anonymous callers.

Methods which are not permit-all:

| `entur.jwt.enabled` | `entur.authorization.enabled` | gRPC 7.x | gRPC 8.0.0 | Web and WebFlux (unchanged) |
|---|---|---|---|---|
| `true` | `true` | valid token required | valid token required | valid token required |
| `false` | `true` | **open to anyone** | **rejected with `UNAUTHENTICATED`, also with a valid token, as tokens are not read** | rejected (web 403, WebFlux 401), also with a valid token |
| `true` | `false` | **valid token required** | **open to anonymous callers** | open to anonymous callers |
| `false` | `false` | open to anyone | open to anyone | Spring Boot's default security |

The cells in bold are the changes. An application which set `entur.jwt.enabled=false` and relied on gRPC being open now rejects the calls. An application which set `entur.authorization.enabled=false`, for example to open its web endpoints, now has open gRPC methods. See [server-properties.md](server-properties.md#access-with-jwt-or-authorization-disabled) for what to do.

Methods which are permit-all (unchanged):

| `entur.jwt.enabled` | `entur.authorization.enabled` | gRPC 7.x | gRPC 8.0.0 | Web and WebFlux |
|---|---|---|---|---|
| `true` | `true` | open; a token which is present must be valid | open; a token which is present must be valid | open; a token which is present must be valid |
| `false` | `true` | open; tokens are ignored | open; tokens are ignored | open; tokens are ignored |
| `true` | `false` | open; a token which is present must be valid | open; a token which is present must be valid | open; a token which is present must be valid |
| `false` | `false` | open to anyone | open to anyone | Spring Boot's default security |

