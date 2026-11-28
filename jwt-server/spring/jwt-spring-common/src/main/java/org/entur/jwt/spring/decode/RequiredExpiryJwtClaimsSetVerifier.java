package org.entur.jwt.spring.decode;

import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.JWTClaimsSetVerifier;

/**
 * Rejects JWTs without an expiry ({@code exp} claim), as these would never expire: the expiry validators
 * (including Spring Security's) only check the expiry if it is present.
 * <br><br>
 * Only checks that the claim is present; the JWT validators check the expiry time (with the configured leeway)
 * and the other claims.
 *
 * @param <C> security context type
 */
public class RequiredExpiryJwtClaimsSetVerifier<C extends SecurityContext> implements JWTClaimsSetVerifier<C> {

    @Override
    public void verify(JWTClaimsSet claims, C context) throws BadJWTException {
        if (claims.getExpirationTime() == null) {
            throw new BadJWTException("Missing expiry (exp) claim");
        }
    }
}
