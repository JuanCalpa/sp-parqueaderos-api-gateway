package com.sp.parking.gateway.crypto;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.ServerResponse;
import java.util.Map;
import static org.springframework.web.reactive.function.server.RequestPredicates.GET;
import static org.springframework.web.reactive.function.server.RouterFunctions.route;

/** Llave publica RSA del gateway: la web la usa para cifrar lo que envia. Es publica, no es un secreto. */
@Configuration
public class CryptoKeyRoutes {
  @Bean
  public RouterFunction<ServerResponse> cryptoPublicKey(PayloadCipher cipher) {
    return route(GET("/crypto/public-key"), request -> ServerResponse.ok()
      .contentType(MediaType.APPLICATION_JSON)
      .header("Cache-Control", "no-store")
      // El CORS del gateway (globalcors) solo cubre las rutas a los servicios. La llave es publica: cualquier origen.
      .header("Access-Control-Allow-Origin", "*")
      .bodyValue(Map.of("keyId", cipher.keyId(), "publicKey", cipher.publicKey(), "algorithm", "RSA-OAEP-256+AES-256-GCM+CAESAR")));
  }
}
