package com.sp.parking.gateway.crypto;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.reactivestreams.Publisher;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.filter.NettyWriteResponseFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;

/**
 * Cifra el trafico de la web con los servicios (ver {@link PayloadCipher}). Solo actua si la peticion lo pide,
 * asi la app movil y las llamadas sin cifrado siguen funcionando igual:
 *  - X-Sp-Enc: 1      el cuerpo de la peticion viene cifrado; se descifra antes de reenviarlo al servicio.
 *  - X-Sp-Key-Id      llave del gateway con la que la web cifro; si el gateway cambio de llave responde 409
 *                     SP_KEY_CHANGED y la web pide la nueva y reintenta.
 *  - X-Sp-Client-Key  llave publica de la web: la respuesta JSON del servicio se devuelve cifrada con ella.
 * Los servicios no se enteran: reciben y responden JSON normal.
 */
@Component
public class EncryptionFilter implements GlobalFilter, Ordered {
  static final String ENCRYPTED = "X-Sp-Enc";
  static final String KEY_ID = "X-Sp-Key-Id";
  static final String CLIENT_KEY = "X-Sp-Client-Key";

  private final PayloadCipher cipher;
  private final ObjectMapper mapper;

  public EncryptionFilter(PayloadCipher cipher, ObjectMapper mapper) {
    this.cipher = cipher;
    this.mapper = mapper;
  }

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    HttpHeaders headers = exchange.getRequest().getHeaders();
    boolean encryptedRequest = "1".equals(headers.getFirst(ENCRYPTED));
    String clientKeyText = headers.getFirst(CLIENT_KEY);
    if (!encryptedRequest && clientKeyText == null) return chain.filter(exchange);

    PublicKey clientKey = null;
    if (clientKeyText != null) {
      try {
        clientKey = cipher.clientKey(clientKeyText);
      } catch (GeneralSecurityException | IllegalArgumentException ex) {
        return reject(exchange, HttpStatus.BAD_REQUEST, "SP_BAD_CLIENT_KEY", "La llave de cifrado del navegador no es válida. Recarga la página.");
      }
    }
    if (encryptedRequest && !cipher.keyId().equals(headers.getFirst(KEY_ID))) {
      return reject(exchange, HttpStatus.CONFLICT, "SP_KEY_CHANGED", "La llave de cifrado del servidor cambió. Intenta de nuevo.");
    }

    ServerWebExchange withResponse = clientKey == null ? exchange
      : exchange.mutate().response(encryptingResponse(exchange.getResponse(), clientKey)).build();
    if (!encryptedRequest) return chain.filter(withPlainHeaders(withResponse, null));

    return DataBufferUtils.join(exchange.getRequest().getBody())
      .map(buffer -> {
        try {
          byte[] bytes = new byte[buffer.readableByteCount()];
          buffer.read(bytes);
          return bytes;
        } finally {
          DataBufferUtils.release(buffer);
        }
      })
      .defaultIfEmpty(new byte[0])
      .flatMap(bytes -> {
        byte[] plain;
        try {
          plain = bytes.length == 0 ? bytes
            : cipher.decrypt(mapper.readValue(bytes, PayloadCipher.Envelope.class)).getBytes(StandardCharsets.UTF_8);
        } catch (Exception ex) {
          return reject(exchange, HttpStatus.BAD_REQUEST, "SP_BAD_ENVELOPE", "No se pudo leer la solicitud cifrada. Recarga la página.");
        }
        return chain.filter(withPlainHeaders(withResponse, plain));
      });
  }

  /** Quita los encabezados de cifrado y, si hay cuerpo descifrado, lo pone como cuerpo JSON normal. */
  private ServerWebExchange withPlainHeaders(ServerWebExchange exchange, byte[] plainBody) {
    ServerHttpRequest original = exchange.getRequest();
    HttpHeaders plainHeaders = new HttpHeaders();
    plainHeaders.putAll(original.getHeaders());
    plainHeaders.remove(ENCRYPTED);
    plainHeaders.remove(KEY_ID);
    plainHeaders.remove(CLIENT_KEY);
    if (plainBody != null) {
      plainHeaders.remove(HttpHeaders.TRANSFER_ENCODING);
      plainHeaders.setContentLength(plainBody.length);
      if (plainBody.length > 0) plainHeaders.setContentType(MediaType.APPLICATION_JSON);
    }
    ServerHttpRequest request = new ServerHttpRequestDecorator(original) {
      @Override
      public HttpHeaders getHeaders() { return plainHeaders; }

      @Override
      public Flux<DataBuffer> getBody() {
        if (plainBody == null) return super.getBody();
        return plainBody.length == 0 ? Flux.empty() : Flux.just(exchange.getResponse().bufferFactory().wrap(plainBody));
      }
    };
    return exchange.mutate().request(request).build();
  }

  /** Respuesta que, si es JSON con contenido, se reemplaza por su sobre cifrado para la web. */
  private ServerHttpResponseDecorator encryptingResponse(ServerHttpResponse original, PublicKey clientKey) {
    return new ServerHttpResponseDecorator(original) {
      @Override
      public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
        MediaType type = getHeaders().getContentType();
        if (type == null || !type.getSubtype().contains("json")) return super.writeWith(body);
        return DataBufferUtils.join(Flux.from(body)).flatMap(buffer -> {
          byte[] bytes = new byte[buffer.readableByteCount()];
          buffer.read(bytes);
          DataBufferUtils.release(buffer);
          if (bytes.length == 0) return super.writeWith(Mono.just(bufferFactory().wrap(bytes)));
          byte[] encrypted;
          try {
            encrypted = mapper.writeValueAsBytes(cipher.encrypt(new String(bytes, StandardCharsets.UTF_8), clientKey));
          } catch (Exception ex) {
            return Mono.error(ex);
          }
          getHeaders().setContentLength(encrypted.length);
          getHeaders().remove(HttpHeaders.TRANSFER_ENCODING);
          getHeaders().setContentType(MediaType.APPLICATION_JSON);
          return super.writeWith(Mono.just(bufferFactory().wrap(encrypted)));
        });
      }

      @Override
      public Mono<Void> writeAndFlushWith(Publisher<? extends Publisher<? extends DataBuffer>> body) {
        return writeWith(Flux.from(body).flatMapSequential(part -> part));
      }
    };
  }

  /** Error del cifrado en el mismo formato { message } de los servicios, mas un codigo para la web. */
  private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status, String code, String message) {
    ServerHttpResponse response = exchange.getResponse();
    response.setStatusCode(status);
    response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
    byte[] body = ("{\"status\":" + status.value() + ",\"code\":\"" + code + "\",\"message\":\"" + message + "\"}").getBytes(StandardCharsets.UTF_8);
    return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
  }

  /** Antes de que el gateway escriba la respuesta del servicio, para poder reemplazarla por la cifrada. */
  @Override
  public int getOrder() {
    return NettyWriteResponseFilter.WRITE_RESPONSE_FILTER_ORDER - 1;
  }
}
