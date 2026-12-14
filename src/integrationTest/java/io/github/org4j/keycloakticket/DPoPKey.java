package io.github.org4j.keycloakticket;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

/** An app's P-256 key, making DPoP proofs (RFC 9449) as the phone would. */
final class DPoPKey {

  private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

  private final KeyPair pair;
  private final String x;
  private final String y;

  DPoPKey() throws GeneralSecurityException {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    pair = generator.generateKeyPair();
    ECPublicKey key = (ECPublicKey) pair.getPublic();
    x = coordinate(key.getW().getAffineX());
    y = coordinate(key.getW().getAffineY());
  }

  String thumbprint() throws GeneralSecurityException {
    String jwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
    return BASE64URL.encodeToString(
        MessageDigest.getInstance("SHA-256").digest(jwk.getBytes(StandardCharsets.UTF_8)));
  }

  String proof(String method, String url) throws GeneralSecurityException {
    String header =
        "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\""
            + x
            + "\",\"y\":\""
            + y
            + "\"}}";
    String payload =
        "{\"jti\":\""
            + UUID.randomUUID()
            + "\",\"htm\":\""
            + method
            + "\",\"htu\":\""
            + url
            + "\",\"iat\":"
            + Instant.now().getEpochSecond()
            + "}";
    String signed = encode(header) + "." + encode(payload);
    Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
    signature.initSign(pair.getPrivate());
    signature.update(signed.getBytes(StandardCharsets.US_ASCII));
    return signed + "." + BASE64URL.encodeToString(signature.sign());
  }

  private static String encode(String json) {
    return BASE64URL.encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  private static String coordinate(BigInteger value) {
    byte[] bytes = value.toByteArray();
    byte[] fixed = new byte[32];
    int length = Math.min(bytes.length, 32);
    System.arraycopy(bytes, bytes.length - length, fixed, 32 - length, length);
    return BASE64URL.encodeToString(Arrays.copyOf(fixed, 32));
  }
}
