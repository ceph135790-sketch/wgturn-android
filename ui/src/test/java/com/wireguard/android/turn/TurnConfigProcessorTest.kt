/*
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import com.wireguard.config.Config
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.StringReader

class TurnConfigProcessorTest {
    @Test
    fun activeTurnRewritePreservesAwgI1AndMarksRelayDiagnostic() {
        val key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        val source = """
            [Interface]
            PrivateKey = $key
            Address = 10.2.0.2/32
            MTU = 1280
            I1 = <b 01020304>

            [Peer]
            PublicKey = $key
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 192.0.2.1:51820
            #@wgt:EnableTURN = true
            #@wgt:IPPort = 192.0.2.1:51820
            #@wgt:Mode = vk_teams
            #@wgt:PeerType = wireguard
        """.trimIndent()

        val config = Config.parse(BufferedReader(StringReader(source)))
        val settings = TurnConfigProcessor.extractTurnSettings(config)
        assertNotNull(settings)
        assertTrue(settings!!.awgI1Configured)

        val activeConfig = TurnConfigProcessor.modifyConfigForActiveTurn(config, settings)
        assertEquals("<b 01020304>", activeConfig.`interface`.specialJunkI1.orElse(null))
        assertTrue(activeConfig.toWgUserspaceString().contains("i1=<b 01020304>\\n"))
    }
}
