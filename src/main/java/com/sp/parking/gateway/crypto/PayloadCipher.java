package com.sp.parking.gateway.crypto;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Cifrado de los datos que viajan entre la web y el gateway, para que no se lean en texto plano (por ejemplo
 * en la pestaña Network del navegador).
 *
 * Capas, en este orden al cifrar:
 *  1. Cesar: desplaza letras (A-Z, a-z) y digitos del JSON. Es una capa de ofuscacion, no de seguridad.
 *  2. AES-256-GCM con una llave nueva para cada mensaje: cifra el contenido (RSA solo no puede cifrar
 *     mas de ~190 bytes).
 *  3. RSA-OAEP (SHA-256) asimetrico: cifra esa llave AES. Lo que envia la web se cifra con la llave publica
 *     del gateway; lo que responde el gateway, con la llave publica que la web genera en cada carga de pagina.
 *
 * Sobre: {"sp":1,"k":"<llave AES cifrada con RSA>","iv":"<iv>","d":"<datos>"} (base64).
 */
@Component
public class PayloadCipher {
  /** Desplazamiento del cifrado Cesar; debe ser el mismo en la web (core/crypto/payload-crypto.ts). */
  static final int CAESAR_SHIFT = 7;
  private static final String RSA = "RSA/ECB/OAEPPadding";
  private static final OAEPParameterSpec OAEP = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
  private static final SecureRandom RANDOM = new SecureRandom();

  private final KeyPair serverKeys;
  private final String publicKeyBase64;
  private final String keyId;

  /**
   * GATEWAY_RSA_PRIVATE_KEY (PKCS#8 en base64) deja la llave fija entre reinicios; sin ella se genera una al
   * arrancar y la web pide la nueva automaticamente.
   */
  public PayloadCipher(@Value("${gateway.crypto.private-key:}") String privateKeyBase64) throws GeneralSecurityException {
    this.serverKeys = privateKeyBase64 == null || privateKeyBase64.isBlank() ? generate() : load(privateKeyBase64.trim());
    byte[] spki = serverKeys.getPublic().getEncoded();
    this.publicKeyBase64 = Base64.getEncoder().encodeToString(spki);
    this.keyId = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(spki)).substring(0, 16);
  }

  public String publicKey() { return publicKeyBase64; }
  public String keyId() { return keyId; }

  /** Descifra un sobre enviado por la web con la llave publica del gateway. Devuelve el JSON original. */
  public String decrypt(Envelope envelope) throws GeneralSecurityException {
    Cipher rsa = Cipher.getInstance(RSA);
    rsa.init(Cipher.DECRYPT_MODE, serverKeys.getPrivate(), OAEP);
    byte[] aesKey = rsa.doFinal(b64(envelope.k()));
    Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
    aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, b64(envelope.iv())));
    String shifted = new String(aes.doFinal(b64(envelope.d())), StandardCharsets.UTF_8);
    return caesar(shifted, -CAESAR_SHIFT);
  }

  /** Cifra una respuesta para la web con la llave publica que ella envio (X-Sp-Client-Key). */
  public Envelope encrypt(String json, PublicKey clientKey) throws GeneralSecurityException {
    KeyGenerator generator = KeyGenerator.getInstance("AES");
    generator.init(256);
    SecretKey aesKey = generator.generateKey();
    byte[] iv = new byte[12];
    RANDOM.nextBytes(iv);
    Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
    aes.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(128, iv));
    byte[] data = aes.doFinal(caesar(json, CAESAR_SHIFT).getBytes(StandardCharsets.UTF_8));
    Cipher rsa = Cipher.getInstance(RSA);
    rsa.init(Cipher.ENCRYPT_MODE, clientKey, OAEP);
    byte[] wrapped = rsa.doFinal(aesKey.getEncoded());
    Base64.Encoder encoder = Base64.getEncoder();
    return new Envelope(1, encoder.encodeToString(wrapped), encoder.encodeToString(iv), encoder.encodeToString(data));
  }

  /** Llave publica RSA de la web (SPKI en base64, como la exporta WebCrypto). */
  public PublicKey clientKey(String spkiBase64) throws GeneralSecurityException {
    PublicKey key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(b64(spkiBase64)));
    if (key instanceof java.security.interfaces.RSAPublicKey rsa && rsa.getModulus().bitLength() < 2048) {
      throw new GeneralSecurityException("La llave de la web debe ser de al menos 2048 bits");
    }
    return key;
  }

  /** Cesar sobre letras ASCII (mod 26) y digitos (mod 10); el resto de caracteres no cambia. */
  static String caesar(String text, int shift) {
    StringBuilder out = new StringBuilder(text.length());
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c >= 'a' && c <= 'z') out.append((char) ('a' + Math.floorMod(c - 'a' + shift, 26)));
      else if (c >= 'A' && c <= 'Z') out.append((char) ('A' + Math.floorMod(c - 'A' + shift, 26)));
      else if (c >= '0' && c <= '9') out.append((char) ('0' + Math.floorMod(c - '0' + shift, 10)));
      else out.append(c);
    }
    return out.toString();
  }

  private static byte[] b64(String value) {
    return Base64.getDecoder().decode(value == null ? "" : value);
  }

  private static KeyPair generate() throws GeneralSecurityException {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048, RANDOM);
    return generator.generateKeyPair();
  }

  private static KeyPair load(String pkcs8Base64) throws GeneralSecurityException {
    KeyFactory factory = KeyFactory.getInstance("RSA");
    PrivateKey privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(b64(pkcs8Base64)));
    RSAPrivateCrtKey crt = (RSAPrivateCrtKey) privateKey;
    PublicKey publicKey = factory.generatePublic(new RSAPublicKeySpec(crt.getModulus(), crt.getPublicExponent()));
    return new KeyPair(publicKey, privateKey);
  }

  /** Sobre cifrado que viaja en el cuerpo de la peticion o de la respuesta. */
  public record Envelope(int sp, String k, String iv, String d) {}
}
