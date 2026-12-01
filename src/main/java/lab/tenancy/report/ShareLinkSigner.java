package lab.tenancy.report;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Signs share links for invoices so they can be opened without an API key.
 *
 * <p>The HMAC key comes from configuration ({@code app.share-link.secret}, normally the
 * {@code SHARE_LINK_SECRET} environment variable or a secrets manager), never from source.
 * The application refuses to start without a key of at least 256 bits.
 */
@Component
public class ShareLinkSigner {

    static final int MIN_SECRET_LENGTH = 32;

    private final SecretKeySpec key;

    public ShareLinkSigner(@Value("${app.share-link.secret:}") String secret) {
        if (secret == null || secret.isBlank() || secret.length() < MIN_SECRET_LENGTH) {
            throw new IllegalStateException(
                    "app.share-link.secret (env SHARE_LINK_SECRET) must be set to at least "
                            + MIN_SECRET_LENGTH + " characters");
        }
        this.key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    public String sign(String tenantId, long invoiceId) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            byte[] sig = mac.doFinal((tenantId + ":" + invoiceId).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(sig);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to sign share link", e);
        }
    }
}
