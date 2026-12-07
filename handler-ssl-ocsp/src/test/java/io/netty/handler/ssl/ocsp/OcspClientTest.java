/*
 * Copyright 2022 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.ssl.ocsp;

import io.netty.channel.Channel;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.handler.ssl.ocsp.OcspTestUtil.CertAndKey;
import io.netty.resolver.dns.DnsNameResolver;
import io.netty.util.concurrent.Promise;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static io.netty.handler.ssl.ocsp.OcspServerCertificateValidator.createDefaultResolver;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.buildCertificate;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.ocspUrlExtension;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.startOcspResponder;
import static org.junit.jupiter.api.Assertions.assertNull;

class OcspClientTest {

    @Test
    void simpleOcspQueryTest() throws Exception {
        CertAndKey caRoot = buildCertificate("CN=TrustedRootCA", true, null);

        EventLoopGroup serverGroup = new NioEventLoopGroup(1);
        try {
            // Start a local OCSP responder so the test never leaves the loopback interface.
            Channel server = startOcspResponder(serverGroup, caRoot);
            try {
                CertAndKey serverCert = buildCertificate("CN=TargetServer", false, caRoot,
                        ocspUrlExtension(server));

                DnsNameResolver resolver = createDefaultResolver(IoTransport.DEFAULT);
                try {
                    Promise<BasicOCSPResp> promise = OcspClient.query(serverCert.certificate, caRoot.certificate,
                            true, IoTransport.DEFAULT, resolver);
                    BasicOCSPResp basicOCSPResp = promise.get(10, TimeUnit.SECONDS);

                    // 'null' means certificate is valid
                    assertNull(basicOCSPResp.getResponses()[0].getCertStatus());
                } finally {
                    resolver.close();
                }
            } finally {
                server.close().sync();
            }
        } finally {
            serverGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }
}
