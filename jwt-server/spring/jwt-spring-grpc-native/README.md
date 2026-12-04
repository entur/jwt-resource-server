# Json Web Token Spring Boot Starter for Spring gRPC with Native gRPC server
Configure JWT issuers like in the Spring Boot Starter sibling project.

## Usage 

The authorization tokens are parsed by a gRPC interceptor and passed along using the gRPC request context. Enforce  authorization (manually) using utility methods from the `GrpcAuthorization` interface:

```
requireAllAuthorities("read", "modify");
```

To access the token directly, use

```
JwtAuthenticationToken authentication = getToken();
```

### Anonymous access
Anonymous access must be explicitly configured:

```
entur:
  authorization:
    permit-all:
      grpc:
        services:
          - name: org.entur.jwt.spring.grpc.test.GreetingService
            methods:
              - unprotected
              - unprotectedWithOptionalTenant
```

### Disabling authorization
Setting `entur.authorization.enabled=false` allows anonymous access to all gRPC methods (the permit-all configuration above is then ignored). Tokens which are present are still validated, so calls with an invalid token are rejected with `UNAUTHENTICATED`. Enforce authorization manually using `GrpcAuthorization` where needed.

```
entur:
  authorization:
    enabled: false
```

Note that this property also applies to the Spring Web / WebFlux modules, if present.

### Disabling JWT
Setting `entur.jwt.enabled=false` disables JWT authentication. Like for the Spring Web / WebFlux modules, authorization is still enforced: only the permit-all methods are accessible, other calls are rejected with `UNAUTHENTICATED`. To allow anonymous access to all gRPC methods, also set `entur.authorization.enabled=false`.

See the [server README](../../README.md#disabling-jwt-or-authorization) for all combinations of `entur.jwt.enabled` and `entur.authorization.enabled`, for gRPC as well as web and WebFlux.

### Servlet gRPC
Only the native gRPC server is supported. Startup fails if Spring Boot configures servlet gRPC (i.e. if `grpc-servlet-jakarta` is on the classpath of a servlet web application); set `spring.grpc.server.servlet.enabled=false` to use the native gRPC server instead.

### MDC logging
If you have added MDC log mappings, 

```
entur:
  jwt:
    mdc:
      enabled: true
      mappings:
      - from: iss
        to: issuer
      - from: azp
        to: azp
```

also implement a bean of type `GrpcMdcAdapter`, which receives the mapped values (for example by delegating to your logging framework's MDC).

The JWT is only available to interceptors running after the authentication interceptor, so the MDC interceptor is ordered right after the Spring gRPC security interceptors by default. Use `entur.jwt.mdc.grpc.interceptor-order` to change the order (interceptors with a lower value run first); an order that is not above `GrpcSecurity.AUTHENTICATION_PROCESS_ORDER` results in no values at all.

```
entur:
  jwt:
    mdc:
      grpc:
        interceptor-order: 100
```
