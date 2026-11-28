package org.entur.jwt.client;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static com.google.common.truth.Truth.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The HttpURLConnection providers must not follow redirects, as the request body (with the client secret)
 * would then be sent again to the redirect target. Uses real HTTP servers, as the redirects are followed by the JDK.
 */
public class UrlAccessTokenProviderRedirectTest {

    private static final Map<String, Object> PARAMETERS = Map.of("client_id", "id", "client_secret", "secret");

    private HttpServer redirecting;
    private HttpServer target;
    private final AtomicInteger targetRequests = new AtomicInteger();

    @BeforeEach
    public void startServers() throws IOException {
        target = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        target.createContext("/", exchange -> {
            targetRequests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] body = "{\"access_token\": \"x.y.z\", \"token_type\": \"Bearer\", \"expires_in\": 3600}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        target.start();

        redirecting = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        redirecting.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            // 307 keeps the method and body
            exchange.getResponseHeaders().add("Location", url(target, exchange.getRequestURI().getPath()).toString());
            exchange.sendResponseHeaders(307, -1);
            exchange.close();
        });
        redirecting.start();
    }

    @AfterEach
    public void stopServers() {
        redirecting.stop(0);
        target.stop(0);
    }

    private static URL url(HttpServer server, String path) {
        try {
            return new URL("http://" + server.getAddress().getHostString() + ":" + server.getAddress().getPort() + path);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    public void shouldNotFollowRedirectWhenIssuingToken() throws Exception {
        try (UrlAccessTokenProvider provider = new UrlAccessTokenProvider(url(redirecting, "/token"), PARAMETERS, Collections.emptyMap(), 5000, 5000)) {
            AccessTokenException e = assertThrows(AccessTokenException.class, () -> provider.getAccessToken(false));
            assertThat(e).hasMessageThat().contains("307");
        }
        assertThat(targetRequests.get()).isEqualTo(0);
    }

    @Test
    public void shouldNotFollowRedirectWhenIssuingStatefulToken() throws Exception {
        try (StatefulUrlAccessTokenProvider provider = new StatefulUrlAccessTokenProvider(url(redirecting, "/token"), PARAMETERS, Collections.emptyMap(), 5000, 5000,
                url(redirecting, "/refresh"), url(redirecting, "/revoke"))) {
            AccessTokenException e = assertThrows(AccessTokenException.class, () -> provider.getAccessToken(false));
            assertThat(e).hasMessageThat().contains("307");
        }
        assertThat(targetRequests.get()).isEqualTo(0);
    }
}
