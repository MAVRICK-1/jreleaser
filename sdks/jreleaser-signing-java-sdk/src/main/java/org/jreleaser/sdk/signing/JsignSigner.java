/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Copyright 2020-2025 The JReleaser authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jreleaser.sdk.signing;

import net.jsign.AuthenticodeSigner;
import net.jsign.DigestAlgorithm;
import net.jsign.KeyStoreBuilder;
import net.jsign.KeyStoreType;
import net.jsign.Signable;
import net.jsign.timestamp.TimestampingMode;
import org.jreleaser.bundle.RB;
import org.jreleaser.model.api.JReleaserContext;
import org.jreleaser.model.api.signing.SigningException;
import org.jreleaser.model.api.signing.Signing;

import java.io.File;
import java.nio.file.Path;
import java.security.KeyStore;

import static org.jreleaser.util.StringUtils.isBlank;
import static org.jreleaser.util.StringUtils.isNotBlank;

/**
 * @author Andres Almiray
 * @since 1.16.0
 */
public class JsignSigner {
    private final JReleaserContext context;
    private final Signing.Jsign jsign;
    
    public JsignSigner(JReleaserContext context, Signing.Jsign jsign) {
        this.context = context;
        this.jsign = jsign;
    }
    
    public void sign(Path input, Path output) throws SigningException {
        context.getLogger().debug(RB.$("jsign.signing"), 
            context.relativizeToBasedir(input));
        
        try {
            AuthenticodeSigner signer;
            
            // Use keystore
            KeyStoreBuilder keyStoreBuilder = new KeyStoreBuilder()
                .keystore(resolveKeystore())
                .storepass(resolveStorepass());
            
            String storeType = resolveStoreType();
            if (isNotBlank(storeType)) {
                keyStoreBuilder.storetype(KeyStoreType.valueOf(storeType));
            }
            
            KeyStore keyStore = keyStoreBuilder.build();
            signer = new AuthenticodeSigner(keyStore, resolveAlias(), resolveStorepass());
            
            // Configure timestamping
            String tsaUrl = resolveTsaUrl();
            if (isNotBlank(tsaUrl)) {
                signer.withTimestamping(true)
                      .withTimestampingMode(TimestampingMode.AUTHENTICODE)
                      .withTimestampingAuthority(tsaUrl);
            }
            
            // Configure algorithm
            String algorithm = resolveAlgorithm();
            if (isNotBlank(algorithm)) {
                signer.withDigestAlgorithm(DigestAlgorithm.valueOf(algorithm.replace("-", "_")));
            }
            
            // Configure replacement option - jsign API doesn't have withReplaceSignatures method
            // The replace functionality is handled differently in jsign
            
            // Sign the file
            try (Signable signable = Signable.of(input.toFile())) {
                signer.sign(signable);
            }
            
            // Copy to output if different from input
            if (!input.equals(output)) {
                context.getLogger().debug(RB.$("jsign.signing.to"), 
                    context.relativizeToBasedir(output));
                java.nio.file.Files.copy(input, output, 
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
            
        } catch (Exception e) {
            throw new SigningException(RB.$("ERROR_signing_sign_file", 
                context.relativizeToBasedir(input)), e);
        }
    }
    
    private String resolveKeystore() {
        String value = System.getProperty(Signing.JSIGN_KEYSTORE, System.getenv(Signing.JSIGN_KEYSTORE));
        return isNotBlank(value) ? value : jsign.getKeystore();
    }
    
    private String resolveAlias() {
        String value = System.getProperty(Signing.JSIGN_ALIAS, System.getenv(Signing.JSIGN_ALIAS));
        return isNotBlank(value) ? value : jsign.getAlias();
    }
    
    private String resolveStorepass() {
        String value = System.getProperty(Signing.JSIGN_STOREPASS, System.getenv(Signing.JSIGN_STOREPASS));
        return isNotBlank(value) ? value : jsign.getStorepass();
    }
    
    private String resolveStoreType() {
        return jsign.getStoreType();
    }
    
    private String resolveTsaUrl() {
        if (isBlank(jsign.getTsaUrl())) {
            return "http://timestamp.sectigo.com";
        }
        return jsign.getTsaUrl();
    }
    
    private String resolveAlgorithm() {
        if (isBlank(jsign.getAlgorithm())) {
            return "SHA-256";
        }
        return jsign.getAlgorithm();
    }
}