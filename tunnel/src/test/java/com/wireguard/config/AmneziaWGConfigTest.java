/*
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.config;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.StringReader;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class AmneziaWGConfigTest {
    private static final String KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    private static final String HEADER_PROTECTION_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    @Test
    public void parsesAndSerializesAwg20And31WithoutLosingParameters() throws Exception {
        final String source =
                "[Interface]\n" +
                "PrivateKey = " + KEY + "\n" +
                "Address = 10.10.0.2/32\n" +
                "DNS = 1.1.1.1\n" +
                "Jc = 4\nJmin = 10\nJmax = 50\n" +
                "S1 = 12\nS2 = 13\nS3 = 14\nS4 = 15\n" +
                "H1 = 111111111\nH2 = 222222222\nH3 = 333333333\nH4 = 444444444\n" +
                "I1 = <b 01020304>\nI2 = <t><r 8>\nI3 = <rc 6>\nI4 = <rd 4>\nI5 = <d>\n" +
                "HeaderProtectionKey = " + HEADER_PROTECTION_KEY + "\n" +
                "ContentPaddingAddition = 16-32\n" +
                "RekeyAfterTime = 120\nRekeyTimeout = 5\nRejectAfterTime = 180\n" +
                "KeepaliveTimeout = 10\nMaxHandshakeAttempts = 15\n" +
                "RandomTrailers = on\nDisableCookies = off\n" +
                "\n[Peer]\n" +
                "PublicKey = " + KEY + "\n" +
                "AllowedIPs = 0.0.0.0/0, ::/0\n" +
                "Endpoint = 192.0.2.1:51820\n" +
                "PersistentKeepalive = 25\n";

        final Config config = Config.parse(new BufferedReader(new StringReader(source)));
        final String uapi = config.toWgUserspaceString();
        assertTrue(uapi.contains("jc=4\n"));
        assertTrue(uapi.contains("jmin=10\n"));
        assertTrue(uapi.contains("jmax=50\n"));
        assertTrue(uapi.contains("s1=12\n"));
        assertTrue(uapi.contains("s4=15\n"));
        assertEquals("111111111", config.getInterface().getInitPacketMagicHeader().orElse(null));
        assertTrue("H1 UAPI missing, got: " + uapi, uapi.contains("h1=111111111\n"));
        assertEquals("444444444", config.getInterface().getTransportPacketMagicHeader().orElse(null));
        assertTrue("H4 UAPI missing, got: " + uapi, uapi.contains("h4=444444444\n"));
        assertTrue(uapi.contains("i1=<b 01020304>\n"));
        assertTrue(uapi.contains("i2=<t><r 8>\n"));
        assertTrue(uapi.contains("i3=<rc 6>\n"));
        assertTrue(uapi.contains("i4=<rd 4>\n"));
        assertTrue(uapi.contains("i5=<d>\n"));
        assertTrue(uapi.contains("header_protection_key="));
        assertTrue(uapi.contains("content_padding_addition=16-32\n"));
        assertTrue(uapi.contains("rekey_after_time=120\n"));
        assertTrue(uapi.contains("rekey_timeout=5\n"));
        assertTrue(uapi.contains("reject_after_time=180\n"));
        assertTrue(uapi.contains("keepalive_timeout=10\n"));
        assertTrue(uapi.contains("max_handshake_attempts=15\n"));
        assertTrue(uapi.contains("random_trailers=1\n"));
        assertTrue(uapi.contains("disable_cookies=0\n"));

        final String quick = config.toWgQuickString();
        assertTrue(quick.contains("I1 = <b 01020304>\n"));
        assertTrue(quick.contains("HeaderProtectionKey = " + HEADER_PROTECTION_KEY + "\n"));
        assertEquals(uapi, Config.parse(new BufferedReader(new StringReader(quick))).toWgUserspaceString());
    }

    @Test
    public void standardWireGuardConfigurationRemainsCompatible() throws Exception {
        final String source =
                "[Interface]\nPrivateKey = " + KEY + "\nAddress = 10.0.0.2/32\n" +
                "\n[Peer]\nPublicKey = " + KEY + "\nAllowedIPs = 0.0.0.0/0\n" +
                "Endpoint = 198.51.100.10:51820\nPersistentKeepalive = 25\n";
        final Config config = Config.parse(new BufferedReader(new StringReader(source)));
        final String uapi = config.toWgUserspaceString();
        assertTrue(uapi.contains("private_key="));
        assertTrue(uapi.contains("public_key="));
        assertTrue(uapi.contains("allowed_ip=0.0.0.0/0"));
        assertTrue(!uapi.contains("jc="));
    }

    @Test
    public void invalidAwg31BooleanIsRejected() throws Exception {
        final String source = "[Interface]\nPrivateKey = " + KEY + "\nRandomTrailers = truue\n";
        try {
            Config.parse(new BufferedReader(new StringReader(source)));
            fail("Invalid RandomTrailers value must be rejected");
        } catch (BadConfigException e) {
            assertEquals(BadConfigException.Location.RANDOM_TRAILERS, e.getLocation());
            assertEquals(BadConfigException.Reason.INVALID_VALUE, e.getReason());
        }
    }
}
