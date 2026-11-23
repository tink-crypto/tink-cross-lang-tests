// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

package com.google.crypto.tink.testing;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.concurrent.TimeUnit.SECONDS;
import static org.junit.Assert.assertThrows;

import com.google.crypto.tink.TinkProtoParametersFormat;
import com.google.crypto.tink.hybrid.HybridConfig2026;
import com.google.crypto.tink.hybrid.PredefinedHybridParameters;
import com.google.crypto.tink.signature.MlDsaParameters;
import com.google.crypto.tink.signature.PredefinedSignatureParameters;
import com.google.crypto.tink.signature.SignatureConfig2026;
import com.google.crypto.tink.signature.internal.MlDsaPrehashConscrypt;
import com.google.crypto.tink.testing.proto.AnnotatedKeyset;
import com.google.crypto.tink.testing.proto.ComputeChunkedPrehashRequest;
import com.google.crypto.tink.testing.proto.ComputeChunkedPrehashResponse;
import com.google.crypto.tink.testing.proto.ComputePrehashRequest;
import com.google.crypto.tink.testing.proto.ComputePrehashResponse;
import com.google.crypto.tink.testing.proto.CreationRequest;
import com.google.crypto.tink.testing.proto.CreationResponse;
import com.google.crypto.tink.testing.proto.HybridDecryptRequest;
import com.google.crypto.tink.testing.proto.HybridDecryptResponse;
import com.google.crypto.tink.testing.proto.HybridEncryptRequest;
import com.google.crypto.tink.testing.proto.HybridEncryptResponse;
import com.google.crypto.tink.testing.proto.HybridGrpc;
import com.google.crypto.tink.testing.proto.KeysetFromJsonRequest;
import com.google.crypto.tink.testing.proto.KeysetFromJsonResponse;
import com.google.crypto.tink.testing.proto.KeysetGenerateRequest;
import com.google.crypto.tink.testing.proto.KeysetGenerateResponse;
import com.google.crypto.tink.testing.proto.KeysetGrpc;
import com.google.crypto.tink.testing.proto.KeysetPublicRequest;
import com.google.crypto.tink.testing.proto.KeysetPublicResponse;
import com.google.crypto.tink.testing.proto.KeysetTemplateRequest;
import com.google.crypto.tink.testing.proto.KeysetTemplateResponse;
import com.google.crypto.tink.testing.proto.KeysetToJsonRequest;
import com.google.crypto.tink.testing.proto.KeysetToJsonResponse;
import com.google.crypto.tink.testing.proto.SignPrehashGrpc;
import com.google.crypto.tink.testing.proto.SignPrehashRequest;
import com.google.crypto.tink.testing.proto.SignPrehashResponse;
import com.google.crypto.tink.testing.proto.SignatureGrpc;
import com.google.crypto.tink.testing.proto.SignatureSignRequest;
import com.google.crypto.tink.testing.proto.SignatureSignResponse;
import com.google.crypto.tink.testing.proto.SignatureVerifyRequest;
import com.google.crypto.tink.testing.proto.SignatureVerifyResponse;
import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import java.security.Security;
import org.conscrypt.Conscrypt;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class AsymmetricTestingServicesTest {
  private Server server;
  private ManagedChannel channel;
  KeysetGrpc.KeysetBlockingStub keysetStub;
  HybridGrpc.HybridBlockingStub hybridStub;
  SignatureGrpc.SignatureBlockingStub signatureStub;
  SignPrehashGrpc.SignPrehashBlockingStub signPrehashStub;

  @Before
  public void setUp() throws Exception {
    Conscrypt.checkAvailability();
    Security.addProvider(Conscrypt.newProvider());
    String serverName = InProcessServerBuilder.generateName();
    server =
        InProcessServerBuilder.forName(serverName)
            .directExecutor()
            .addService(new KeysetServiceImpl())
            .addService(new HybridServiceImpl())
            .addService(new SignatureServiceImpl())
            .addService(new SignPrehashServiceImpl())
            .build()
            .start();
    channel = InProcessChannelBuilder.forName(serverName).directExecutor().build();
    keysetStub = KeysetGrpc.newBlockingStub(channel);
    hybridStub = HybridGrpc.newBlockingStub(channel);
    signatureStub = SignatureGrpc.newBlockingStub(channel);
    signPrehashStub = SignPrehashGrpc.newBlockingStub(channel);
  }

  @After
  public void tearDown() throws Exception {
    assertThat(channel.shutdown().awaitTermination(5, SECONDS)).isTrue();
    assertThat(server.shutdown().awaitTermination(5, SECONDS)).isTrue();
  }

  private static KeysetGenerateResponse generateKeyset(
      KeysetGrpc.KeysetBlockingStub keysetStub, byte[] template) {
    KeysetGenerateRequest genRequest =
        KeysetGenerateRequest.newBuilder().setTemplate(ByteString.copyFrom(template)).build();
    return keysetStub.generate(genRequest);
  }

  private static KeysetPublicResponse publicKeyset(
      KeysetGrpc.KeysetBlockingStub keysetStub, byte[] privateKeyset) {
    KeysetPublicRequest request =
        KeysetPublicRequest.newBuilder()
            .setPrivateKeyset(ByteString.copyFrom(privateKeyset))
            .build();
    return keysetStub.public_(request);
  }

  @Test
  public void hybridDecryptCreateKeyset_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM,
            HybridConfig2026.get());
    KeysetGenerateResponse keysetResponse = generateKeyset(keysetStub, template);
    assertThat(keysetResponse.getErr()).isEmpty();
    CreationResponse response =
        hybridStub.createHybridDecrypt(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(keysetResponse.getKeyset())
                        .build())
                .build());
    assertThat(response.getErr()).isEmpty();
  }

  @Test
  public void hybridDecryptCreateKeyset_fails() throws Exception {
    CreationResponse response =
        hybridStub.createHybridDecrypt(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFrom(new byte[] {(byte) 0x80}))
                        .build())
                .build());
    assertThat(response.getErr()).isNotEmpty();
  }


  @Test
  public void hybridEncryptCreateKeyset_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM,
            HybridConfig2026.get());
    KeysetGenerateResponse keysetResponse = generateKeyset(keysetStub, template);
    assertThat(keysetResponse.getErr()).isEmpty();
    byte[] privateKeyset = keysetResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    CreationResponse response =
        hybridStub.createHybridEncrypt(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(pubResponse.getPublicKeyset())
                        .build())
                .build());
    assertThat(response.getErr()).isEmpty();
  }

  @Test
  public void hybridEncryptCreateKeyset_fails() throws Exception {
    CreationResponse response =
        hybridStub.createHybridEncrypt(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFrom(new byte[] {(byte) 0x80}))
                        .build())
                .build());
    assertThat(response.getErr()).isNotEmpty();
  }

  private static HybridEncryptResponse hybridEncrypt(
      HybridGrpc.HybridBlockingStub hybridStub,
      byte[] publicKeyset,
      byte[] plaintext,
      byte[] contextInfo) {
    HybridEncryptRequest encRequest =
        HybridEncryptRequest.newBuilder()
            .setPublicAnnotatedKeyset(
                AnnotatedKeyset.newBuilder()
                    .setSerializedKeyset(ByteString.copyFrom(publicKeyset))
                    .build())
            .setPlaintext(ByteString.copyFrom(plaintext))
            .setContextInfo(ByteString.copyFrom(contextInfo))
            .build();
    return hybridStub.encrypt(encRequest);
  }

  private static HybridDecryptResponse hybridDecrypt(
      HybridGrpc.HybridBlockingStub hybridStub,
      byte[] privateKeyset,
      byte[] ciphertext,
      byte[] contextInfo) {
    HybridDecryptRequest decRequest =
        HybridDecryptRequest.newBuilder()
            .setPrivateAnnotatedKeyset(
                AnnotatedKeyset.newBuilder()
                    .setSerializedKeyset(ByteString.copyFrom(privateKeyset))
                    .build())
            .setCiphertext(ByteString.copyFrom(ciphertext))
            .setContextInfo(ByteString.copyFrom(contextInfo))
            .build();
    return hybridStub.decrypt(decRequest);
  }

  @Test
  public void hybridGenerateEncryptDecrypt_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM,
            HybridConfig2026.get());
    byte[] plaintext = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);
    byte[] associatedData = "generate_encrypt_decrypt".getBytes(UTF_8);

    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    byte[] privateKeyset = genResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();

    HybridEncryptResponse encResponse =
        hybridEncrypt(hybridStub, publicKeyset, plaintext, associatedData);
    assertThat(encResponse.getErr()).isEmpty();
    byte[] ciphertext = encResponse.getCiphertext().toByteArray();

    HybridDecryptResponse decResponse =
        hybridDecrypt(hybridStub, privateKeyset, ciphertext, associatedData);
    assertThat(decResponse.getErr()).isEmpty();
    byte[] output = decResponse.getPlaintext().toByteArray();

    assertThat(output).isEqualTo(plaintext);
  }

  @Test
  public void publicKeyset_failsOnBadKeyset() throws Exception {
    byte[] badKeyset = "bad keyset".getBytes(UTF_8);
    KeysetPublicResponse response = publicKeyset(keysetStub, badKeyset);
    assertThat(response.getErr()).isNotEmpty();
  }

  @Test
  public void hybridEncrypt_errorOnBadKeyset() throws Exception {
    byte[] badKeyset = "bad keyset".getBytes(UTF_8);
    byte[] plaintext = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);
    byte[] contextInfo = "hybrid_encrypt_bad_keyset".getBytes(UTF_8);
    assertThrows(
        io.grpc.StatusRuntimeException.class,
        () -> hybridEncrypt(hybridStub, badKeyset, plaintext, contextInfo));
  }

  @Test
  public void hybridDecrypt_errorOnBadCiphertext() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM,
            HybridConfig2026.get());
    byte[] badCiphertext = "bad ciphertext".getBytes(UTF_8);
    byte[] contextInfo = "hybrid_decrypt_bad_ciphertext".getBytes(UTF_8);

    KeysetGenerateResponse keysetResponse = generateKeyset(keysetStub, template);
    assertThat(keysetResponse.getErr()).isEmpty();
    byte[] privateKeyset = keysetResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();

    assertThrows(
        io.grpc.StatusRuntimeException.class,
        () -> hybridDecrypt(hybridStub, publicKeyset, badCiphertext, contextInfo));
  }

  @Test
  public void hybridDecrypt_failsOnBadKeyset() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM,
            HybridConfig2026.get());
    byte[] plaintext = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);
    byte[] contextInfo = "hybrid_decrypt_bad_keyset".getBytes(UTF_8);

    KeysetGenerateResponse privateKeysetResponse = generateKeyset(keysetStub, template);
    assertThat(privateKeysetResponse.getErr()).isEmpty();
    byte[] privateKeyset = privateKeysetResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();

    HybridEncryptResponse encResponse =
        hybridEncrypt(hybridStub, publicKeyset, plaintext, contextInfo);
    assertThat(encResponse.getErr()).isEmpty();
    byte[] ciphertext = encResponse.getCiphertext().toByteArray();

    byte[] badKeyset = "bad keyset".getBytes(UTF_8);
    assertThrows(
        io.grpc.StatusRuntimeException.class,
        () -> hybridDecrypt(hybridStub, badKeyset, ciphertext, contextInfo));
  }

  @Test
  public void publicKeySignCreateKeyset_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    KeysetGenerateResponse keysetResponse = generateKeyset(keysetStub, template);
    assertThat(keysetResponse.getErr()).isEmpty();
    CreationResponse response =
        signatureStub.createPublicKeySign(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(keysetResponse.getKeyset())
                        .build())
                .build());
    assertThat(response.getErr()).isEmpty();
  }

  @Test
  public void publicKeySignCreateKeyset_fails() throws Exception {
    CreationResponse response =
        signatureStub.createPublicKeySign(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFrom(new byte[] {(byte) 0x80}))
                        .build())
                .build());
    assertThat(response.getErr()).isNotEmpty();
  }


  @Test
  public void publicKeyVerifyCreateKeyset_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    KeysetGenerateResponse keysetResponse = generateKeyset(keysetStub, template);
    assertThat(keysetResponse.getErr()).isEmpty();
    byte[] privateKeyset = keysetResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    CreationResponse response =
        signatureStub.createPublicKeyVerify(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(pubResponse.getPublicKeyset())
                        .build())
                .build());
    assertThat(response.getErr()).isEmpty();
  }

  @Test
  public void publicKeyVerifyCreateKeyset_fails() throws Exception {
    CreationResponse response =
        signatureStub.createPublicKeyVerify(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFrom(new byte[] {(byte) 0x80}))
                        .build())
                .build());
    assertThat(response.getErr()).isNotEmpty();
  }

  private static SignatureSignResponse signatureSign(
      SignatureGrpc.SignatureBlockingStub signatureStub, byte[] privateKeyset, byte[] data) {
    SignatureSignRequest request =
        SignatureSignRequest.newBuilder()
            .setPrivateAnnotatedKeyset(
                AnnotatedKeyset.newBuilder()
                    .setSerializedKeyset(ByteString.copyFrom(privateKeyset))
                    .build())
            .setData(ByteString.copyFrom(data))
            .build();
    return signatureStub.sign(request);
  }

  private static SignatureVerifyResponse signatureVerify(
      SignatureGrpc.SignatureBlockingStub signatureStub,
      byte[] publicKeyset,
      byte[] signature,
      byte[] data) {
    SignatureVerifyRequest request =
        SignatureVerifyRequest.newBuilder()
            .setPublicAnnotatedKeyset(
                AnnotatedKeyset.newBuilder()
                    .setSerializedKeyset(ByteString.copyFrom(publicKeyset))
                    .build())
            .setSignature(ByteString.copyFrom(signature))
            .setData(ByteString.copyFrom(data))
            .build();
    return signatureStub.verify(request);
  }

  @Test
  public void signatureSignVerify_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    byte[] data = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);

    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    byte[] privateKeyset = genResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();

    SignatureSignResponse signResponse = signatureSign(signatureStub, privateKeyset, data);
    assertThat(signResponse.getErr()).isEmpty();
    byte[] signature = signResponse.getSignature().toByteArray();

    SignatureVerifyResponse verifyResponse =
        signatureVerify(signatureStub, publicKeyset, signature, data);
    assertThat(verifyResponse.getErr()).isEmpty();
  }

  @Test
  public void compositeMlDsaSignVerify_success() throws Exception {
    KeysetTemplateResponse templateResponse =
        keysetStub.getTemplate(
            KeysetTemplateRequest.newBuilder()
                .setTemplateName("COMPOSITE_MLDSA_65_ED25519")
                .build());
    assertThat(templateResponse.getErr()).isEmpty();
    byte[] template = templateResponse.getKeyTemplate().toByteArray();
    byte[] data = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);

    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    byte[] privateKeyset = genResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();

    CreationResponse createSignResponse =
        signatureStub.createPublicKeySign(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFrom(privateKeyset))
                        .build())
                .build());
    assertThat(createSignResponse.getErr()).isEmpty();

    CreationResponse createVerifyResponse =
        signatureStub.createPublicKeyVerify(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFrom(publicKeyset))
                        .build())
                .build());
    assertThat(createVerifyResponse.getErr()).isEmpty();

    SignatureSignResponse signResponse = signatureSign(signatureStub, privateKeyset, data);
    assertThat(signResponse.getErr()).isEmpty();
    byte[] signature = signResponse.getSignature().toByteArray();

    SignatureVerifyResponse verifyResponse =
        signatureVerify(signatureStub, publicKeyset, signature, data);
    assertThat(verifyResponse.getErr()).isEmpty();

    KeysetToJsonResponse toJsonResponse =
        keysetStub.toJson(
            KeysetToJsonRequest.newBuilder()
                .setKeyset(ByteString.copyFrom(privateKeyset))
                .build());
    assertThat(toJsonResponse.getErr()).isEmpty();
    KeysetFromJsonResponse fromJsonResponse =
        keysetStub.fromJson(
            KeysetFromJsonRequest.newBuilder()
                .setJsonKeyset(toJsonResponse.getJsonKeyset())
                .build());
    assertThat(fromJsonResponse.getErr()).isEmpty();
    assertThat(fromJsonResponse.getKeyset().toByteArray()).isEqualTo(privateKeyset);
  }

  @Test
  public void signatureSign_failsOnBadKeyset() throws Exception {
    byte[] badKeyset = "bad keyset".getBytes(UTF_8);
    byte[] data = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);

    SignatureSignResponse response = signatureSign(signatureStub, badKeyset, data);
    assertThat(response.getErr()).isNotEmpty();
  }

  @Test
  public void signatureVerify_failsOnBadSignature() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    byte[] data = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);

    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    byte[] privateKeyset = genResponse.getKeyset().toByteArray();

    KeysetPublicResponse pubResponse = publicKeyset(keysetStub, privateKeyset);
    assertThat(pubResponse.getErr()).isEmpty();
    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();

    SignatureVerifyResponse verifyResponse =
        signatureVerify(signatureStub, publicKeyset, "bad signature".getBytes(UTF_8), data);
    assertThat(verifyResponse.getErr()).isNotEmpty();
  }

  @Test
  public void signatureVerify_failsOnBadKeyset() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    byte[] data = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);

    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    byte[] privateKeyset = genResponse.getKeyset().toByteArray();

    SignatureSignResponse signResponse = signatureSign(signatureStub, privateKeyset, data);
    assertThat(signResponse.getErr()).isEmpty();
    byte[] signature = signResponse.getSignature().toByteArray();

    byte[] badKeyset = "bad keyset".getBytes(UTF_8);
    SignatureVerifyResponse verifyResponse =
        signatureVerify(signatureStub, badKeyset, signature, data);
    assertThat(verifyResponse.getErr()).isNotEmpty();
  }

  @Test
  public void signPrehashCreatePrehashAndPrehashSigner_success() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            MlDsaParameters.create(
                MlDsaParameters.MlDsaInstance.ML_DSA_65,
                MlDsaParameters.Variant.NO_PREFIX_WITH_PREHASH_ID),
            SignatureConfig2026.get());
    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    KeysetPublicResponse pubResponse =
        publicKeyset(keysetStub, genResponse.getKeyset().toByteArray());
    assertThat(pubResponse.getErr()).isEmpty();

    CreationResponse prehashResponse =
        signPrehashStub.createPrehash(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(pubResponse.getPublicKeyset())
                        .build())
                .build());
    CreationResponse signerResponse =
        signPrehashStub.createPrehashSigner(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(genResponse.getKeyset())
                        .build())
                .build());

    // Prehash and SignPrehash for ML-DSA need a Conscrypt version which supports External Mu
    // ML-DSA, including the SHAKE256-512 digest. The released Conscrypt versions, which the
    // open-source build of the testing server uses, don't support it yet (b/458349867). With such a
    // Conscrypt version, creating the primitives must fail.
    if (!MlDsaPrehashConscrypt.isSupported()) {
      assertThat(prehashResponse.getErr()).isNotEmpty();
      assertThat(signerResponse.getErr()).isNotEmpty();
      return;
    }
    assertThat(prehashResponse.getErr()).isEmpty();
    assertThat(signerResponse.getErr()).isEmpty();
  }

  @Test
  public void signPrehashCreatePrehashAndPrehashSigner_failsForUnsupportedKey() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            PredefinedSignatureParameters.ECDSA_P256, SignatureConfig2026.get());
    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    KeysetPublicResponse pubResponse =
        publicKeyset(keysetStub, genResponse.getKeyset().toByteArray());
    assertThat(pubResponse.getErr()).isEmpty();

    CreationResponse prehashResponse =
        signPrehashStub.createPrehash(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(pubResponse.getPublicKeyset())
                        .build())
                .build());
    assertThat(prehashResponse.getErr()).isNotEmpty();
    CreationResponse signerResponse =
        signPrehashStub.createPrehashSigner(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(genResponse.getKeyset())
                        .build())
                .build());
    assertThat(signerResponse.getErr()).isNotEmpty();
  }

  @Test
  public void signPrehashCreatePrehashAndPrehashSigner_failsOnBadKeyset() throws Exception {
    CreationRequest request =
        CreationRequest.newBuilder()
            .setAnnotatedKeyset(
                AnnotatedKeyset.newBuilder()
                    .setSerializedKeyset(ByteString.copyFromUtf8("bad keyset"))
                    .build())
            .build();
    assertThat(signPrehashStub.createPrehash(request).getErr()).isNotEmpty();
    assertThat(signPrehashStub.createPrehashSigner(request).getErr()).isNotEmpty();
  }

  @Test
  public void signPrehashComputeAndSignPrehash_signatureVerifies() throws Exception {
    byte[] template =
        TinkProtoParametersFormat.serialize(
            MlDsaParameters.create(
                MlDsaParameters.MlDsaInstance.ML_DSA_65,
                MlDsaParameters.Variant.NO_PREFIX_WITH_PREHASH_ID),
            SignatureConfig2026.get());
    byte[] data = "The quick brown fox jumps over the lazy dog".getBytes(UTF_8);

    KeysetGenerateResponse genResponse = generateKeyset(keysetStub, template);
    assertThat(genResponse.getErr()).isEmpty();
    KeysetPublicResponse pubResponse =
        publicKeyset(keysetStub, genResponse.getKeyset().toByteArray());
    assertThat(pubResponse.getErr()).isEmpty();

    ComputePrehashResponse prehashResponse =
        signPrehashStub.computePrehash(
            ComputePrehashRequest.newBuilder()
                .setPublicAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(pubResponse.getPublicKeyset())
                        .build())
                .setData(ByteString.copyFrom(data))
                .build());
    // Computing the prehash fails if Conscrypt doesn't support External Mu ML-DSA, which is the
    // case for the released Conscrypt versions used in the open-source build (b/458349867).
    if (!MlDsaPrehashConscrypt.isSupported()) {
      assertThat(prehashResponse.getErr()).isNotEmpty();
      return;
    }
    assertThat(prehashResponse.getErr()).isEmpty();

    SignPrehashResponse signResponse =
        signPrehashStub.signPrehash(
            SignPrehashRequest.newBuilder()
                .setPrivateAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(genResponse.getKeyset())
                        .build())
                .setPrehash(prehashResponse.getPrehash())
                .build());
    assertThat(signResponse.getErr()).isEmpty();

    byte[] publicKeyset = pubResponse.getPublicKeyset().toByteArray();
    byte[] signature = signResponse.getSignature().toByteArray();
    SignatureVerifyResponse verifyResponse =
        signatureVerify(signatureStub, publicKeyset, signature, data);
    assertThat(verifyResponse.getErr()).isEmpty();

    SignatureVerifyResponse badVerifyResponse =
        signatureVerify(signatureStub, publicKeyset, signature, "some other data".getBytes(UTF_8));
    assertThat(badVerifyResponse.getErr()).isNotEmpty();
  }

  @Test
  public void signPrehashComputePrehash_failsOnBadKeyset() throws Exception {
    ComputePrehashResponse response =
        signPrehashStub.computePrehash(
            ComputePrehashRequest.newBuilder()
                .setPublicAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFromUtf8("bad keyset"))
                        .build())
                .setData(ByteString.copyFromUtf8("some data"))
                .build());
    assertThat(response.getErr()).isNotEmpty();
  }

  @Test
  public void signPrehashSignPrehash_failsOnBadKeyset() throws Exception {
    SignPrehashResponse response =
        signPrehashStub.signPrehash(
            SignPrehashRequest.newBuilder()
                .setPrivateAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFromUtf8("bad keyset"))
                        .build())
                .setPrehash(ByteString.copyFromUtf8("some prehash"))
                .build());
    assertThat(response.getErr()).isNotEmpty();
  }

  @Test
  public void signPrehashCreateChunkedPrehash_returnsError() throws Exception {
    CreationResponse response =
        signPrehashStub.createChunkedPrehash(
            CreationRequest.newBuilder()
                .setAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFromUtf8("some keyset")))
                .build());
    assertThat(response.getErr()).contains("Unimplemented in Java");
  }

  @Test
  public void signPrehashComputeChunkedPrehash_returnsError() throws Exception {
    ComputeChunkedPrehashResponse response =
        signPrehashStub.computeChunkedPrehash(
            ComputeChunkedPrehashRequest.newBuilder()
                .setPublicAnnotatedKeyset(
                    AnnotatedKeyset.newBuilder()
                        .setSerializedKeyset(ByteString.copyFromUtf8("some keyset")))
                .addDataChunks(ByteString.copyFromUtf8("some data "))
                .addDataChunks(ByteString.copyFromUtf8("to prehash"))
                .build());
    assertThat(response.getErr()).contains("Unimplemented in Java");
  }
}
