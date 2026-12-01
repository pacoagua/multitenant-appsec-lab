package lab.tenancy.report;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Component;

/**
 * Signs share links for invoices so they can be opened without an API key.
 */
@Component
public class ShareLinkSigner {

    // VULN-3 (hardcoded secret): signing key committed to source control.
    // FAKE value generated for this lab; it has never protected anything real.
    private static final String SHARE_LINK_SECRET = "Zr8Qp2Vx6Ln4Tk9Wm3Hb7Yc1Fd5Js0Ga";

    public String sign(String tenantId, long invoiceId) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(SHARE_LINK_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] sig = mac.doFinal((tenantId + ":" + invoiceId).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(sig);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to sign share link", e);
        }
    }
}
