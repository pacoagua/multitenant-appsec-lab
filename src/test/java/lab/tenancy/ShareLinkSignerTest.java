package lab.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import lab.tenancy.report.ShareLinkSigner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/** Regression tests for VULN-3: hardcoded share-link signing secret. */
class ShareLinkSignerTest {

    private static final String KEY_A = "a".repeat(32);
    private static final String KEY_B = "b".repeat(32);

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "too-short"})
    void refusesToStartWithoutAStrongKey(String secret) {
        assertThatThrownBy(() -> new ShareLinkSigner(secret))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SHARE_LINK_SECRET");
    }

    @Test
    void signatureDependsOnConfiguredKey() {
        assertThat(new ShareLinkSigner(KEY_A).sign("acme", 1))
                .isEqualTo(new ShareLinkSigner(KEY_A).sign("acme", 1))
                .isNotEqualTo(new ShareLinkSigner(KEY_B).sign("acme", 1));
    }

    @Test
    void signatureBindsTenantAndInvoice() {
        ShareLinkSigner signer = new ShareLinkSigner(KEY_A);
        assertThat(signer.sign("acme", 1)).isNotEqualTo(signer.sign("globex", 1));
        assertThat(signer.sign("acme", 1)).isNotEqualTo(signer.sign("acme", 2));
    }
}
