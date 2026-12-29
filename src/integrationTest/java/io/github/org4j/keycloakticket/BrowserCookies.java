package io.github.org4j.keycloakticket;

import java.io.IOException;
import java.net.CookieManager;
import java.net.URI;
import java.util.List;
import java.util.Map;

/** Sends Secure cookies back to plain-HTTP localhost, as a browser does. */
final class BrowserCookies extends CookieManager {

  @Override
  public void put(URI uri, Map<String, List<String>> headers) throws IOException {
    super.put(uri, headers);
    getCookieStore().getCookies().forEach(cookie -> cookie.setSecure(false));
  }
}
