package com.sp.parking.gateway.config;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Sesion de la web en cookie HttpOnly: el navegador no expone el token a JavaScript ni lo muestra en un
 * encabezado Authorization. La web marca sus peticiones con "X-Sp-Session: cookie" y el gateway pasa la
 * cookie a los servicios como "Authorization: Bearer", asi ninguno de ellos cambia.
 *
 * Solo se usa la cookie si viene ese encabezado: un sitio ajeno no puede agregarlo sin pasar por CORS,
 * lo que evita que se aproveche la cookie con un formulario o enlace (CSRF).
 * La app movil sigue enviando su propio Authorization y no se ve afectada.
 */
@Component
public class SessionCookieFilter implements GlobalFilter, Ordered {
  public static final String MODE_HEADER = "X-Sp-Session";
  public static final String COOKIE_NAME = "sp_session";

  @Override
  public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    ServerHttpRequest request = exchange.getRequest();
    // Los servicios nunca necesitan las cookies del navegador.
    if (!"cookie".equalsIgnoreCase(request.getHeaders().getFirst(MODE_HEADER))) {
      if (!request.getHeaders().containsKey(HttpHeaders.COOKIE)) return chain.filter(exchange);
      return chain.filter(exchange.mutate().request(request.mutate().headers(h -> h.remove(HttpHeaders.COOKIE)).build()).build());
    }
    HttpCookie cookie = request.getCookies().getFirst(COOKIE_NAME);
    String token = cookie == null ? null : cookie.getValue();
    ServerHttpRequest withSession = request.mutate().headers(headers -> {
      headers.remove(HttpHeaders.COOKIE);
      headers.remove(HttpHeaders.AUTHORIZATION);
      if (token != null && !token.isBlank()) headers.set(HttpHeaders.AUTHORIZATION, "Bearer " + token);
    }).build();
    return chain.filter(exchange.mutate().request(withSession).build());
  }

  /** Antes del cifrado y del reenvio, para que el servicio reciba el Authorization. */
  @Override
  public int getOrder() {
    return -100;
  }
}
