// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
///////////////////////////////////////////////////////////////////////////////

#include "testing_server_config.h"

#include <memory>
#include <optional>
#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/status/status_matchers.h"
#include "absl/status/statusor.h"
#include "tink/aead.h"
#include "tink/aead/aes_gcm_parameters.h"
#include "tink/aead/legacy_kms_aead_parameters.h"
#include "tink/configuration.h"
#include "tink/daead/aes_siv_parameters.h"
#include "tink/deterministic_aead.h"
#include "tink/hybrid/hpke_parameters.h"
#include "tink/hybrid_decrypt.h"
#include "tink/hybrid_encrypt.h"
#include "tink/internal/configuration_impl.h"
#include "tink/internal/keyset_wrapper_store.h"
#include "tink/jwt/jwt_ecdsa_parameters.h"
#include "tink/jwt/jwt_hmac_parameters.h"
#include "tink/jwt/jwt_mac.h"
#include "tink/jwt/jwt_public_key_sign.h"
#include "tink/jwt/jwt_public_key_verify.h"
#include "tink/keyderivation/keyset_deriver.h"
#include "tink/keyderivation/prf_based_key_derivation_parameters.h"
#include "tink/keyset_handle.h"
#include "tink/mac.h"
#include "tink/mac/hmac_parameters.h"
#include "tink/prf/hkdf_prf_parameters.h"
#include "tink/prf/hmac_prf_parameters.h"
#include "tink/prf/prf_set.h"
#include "tink/public_key_sign.h"
#include "tink/public_key_verify.h"
#include "tink/signature/predefined_signature_parameters.h"
#include "tink/streaming_aead.h"
#include "tink/streamingaead/aes_gcm_hkdf_streaming_parameters.h"
#include "tink/util/fake_kms_client.h"

namespace tink_testing_api {
namespace {

using ::absl_testing::IsOk;
using ::crypto::tink::Aead;
using ::crypto::tink::AesGcmHkdfStreamingParameters;
using ::crypto::tink::AesGcmParameters;
using ::crypto::tink::AesSivParameters;
using ::crypto::tink::DeterministicAead;
using ::crypto::tink::HkdfPrfParameters;
using ::crypto::tink::HmacParameters;
using ::crypto::tink::HmacPrfParameters;
using ::crypto::tink::HpkeParameters;
using ::crypto::tink::HybridDecrypt;
using ::crypto::tink::HybridEncrypt;
using ::crypto::tink::JwtEcdsaParameters;
using ::crypto::tink::JwtHmacParameters;
using ::crypto::tink::JwtMac;
using ::crypto::tink::JwtPublicKeySign;
using ::crypto::tink::JwtPublicKeyVerify;
using ::crypto::tink::KeysetDeriver;
using ::crypto::tink::KeysetHandle;
using ::crypto::tink::LegacyKmsAeadParameters;
using ::crypto::tink::Mac;
using ::crypto::tink::PrfBasedKeyDerivationParameters;
using ::crypto::tink::PrfSet;
using ::crypto::tink::PublicKeySign;
using ::crypto::tink::PublicKeyVerify;
using ::crypto::tink::StreamingAead;
using ::crypto::tink::internal::ConfigurationImpl;
using ::crypto::tink::internal::KeysetWrapperStore;
using ::crypto::tink::test::FakeKmsClient;

TEST(TestingServerConfigTest, RegistersExpectedWrappers) {
  const crypto::tink::Configuration& config = TestingServerConfig();
  absl::StatusOr<const KeysetWrapperStore*> store =
      ConfigurationImpl::GetKeysetWrapperStore(config);
  ASSERT_THAT(store, IsOk());

  EXPECT_THAT((*store)->Get<Mac>(), IsOk());
  EXPECT_THAT((*store)->Get<Aead>(), IsOk());
  EXPECT_THAT((*store)->Get<DeterministicAead>(), IsOk());
  EXPECT_THAT((*store)->Get<StreamingAead>(), IsOk());
  EXPECT_THAT((*store)->Get<HybridDecrypt>(), IsOk());
  EXPECT_THAT((*store)->Get<HybridEncrypt>(), IsOk());
  EXPECT_THAT((*store)->Get<PrfSet>(), IsOk());
  EXPECT_THAT((*store)->Get<PublicKeySign>(), IsOk());
  EXPECT_THAT((*store)->Get<PublicKeyVerify>(), IsOk());
  EXPECT_THAT((*store)->Get<KeysetDeriver>(), IsOk());
  EXPECT_THAT((*store)->Get<JwtMac>(), IsOk());
  EXPECT_THAT((*store)->Get<JwtPublicKeySign>(), IsOk());
  EXPECT_THAT((*store)->Get<JwtPublicKeyVerify>(), IsOk());
}

TEST(TestingServerConfigTest, GetMacPrimitive) {
  absl::StatusOr<HmacParameters> params = HmacParameters::Create(
      /*key_size_in_bytes=*/32, /*cryptographic_tag_size_in_bytes=*/32,
      HmacParameters::HashType::kSha256, HmacParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<Mac>(TestingServerConfig()), IsOk());
}

TEST(TestingServerConfigTest, GetAeadPrimitive) {
  absl::StatusOr<AesGcmParameters> params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<Aead>(TestingServerConfig()), IsOk());
}

TEST(TestingServerConfigTest, GetDeterministicAeadPrimitive) {
  absl::StatusOr<AesSivParameters> params = AesSivParameters::Create(
      /*key_size_in_bytes=*/64, AesSivParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<DeterministicAead>(TestingServerConfig()),
              IsOk());
}

TEST(TestingServerConfigTest, GetStreamingAeadPrimitive) {
  absl::StatusOr<AesGcmHkdfStreamingParameters> params =
      AesGcmHkdfStreamingParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetDerivedKeySizeInBytes(16)
          .SetHashType(AesGcmHkdfStreamingParameters::HashType::kSha256)
          .SetCiphertextSegmentSizeInBytes(4096)
          .Build();
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<StreamingAead>(TestingServerConfig()),
              IsOk());
}

TEST(TestingServerConfigTest, GetHybridPrimitives) {
  absl::StatusOr<HpkeParameters> params =
      HpkeParameters::Builder()
          .SetKemId(HpkeParameters::KemId::kDhkemX25519HkdfSha256)
          .SetKdfId(HpkeParameters::KdfId::kHkdfSha256)
          .SetAeadId(HpkeParameters::AeadId::kAesGcm128)
          .SetVariant(HpkeParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<HybridDecrypt>(TestingServerConfig()),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*handle)->GetPublicKeysetHandle(TestingServerKeyGenConfig());
  ASSERT_THAT(public_handle, IsOk());
  EXPECT_THAT(
      (*public_handle)->GetPrimitive<HybridEncrypt>(TestingServerConfig()),
      IsOk());
}

TEST(TestingServerConfigTest, GetPrfPrimitive) {
  absl::StatusOr<HmacPrfParameters> params = HmacPrfParameters::Create(
      /*key_size_in_bytes=*/32, HmacPrfParameters::HashType::kSha256);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<PrfSet>(TestingServerConfig()), IsOk());
}

TEST(TestingServerConfigTest, GetSignaturePrimitives) {
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(tink_parameters::EcdsaP256(),
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<PublicKeySign>(TestingServerConfig()),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*handle)->GetPublicKeysetHandle(TestingServerKeyGenConfig());
  ASSERT_THAT(public_handle, IsOk());
  EXPECT_THAT(
      (*public_handle)->GetPrimitive<PublicKeyVerify>(TestingServerConfig()),
      IsOk());
}

TEST(TestingServerConfigTest, GetKeysetDeriverPrimitive) {
  absl::StatusOr<HkdfPrfParameters> prf_params = HkdfPrfParameters::Create(
      /*key_size_in_bytes=*/32, HkdfPrfParameters::HashType::kSha256,
      /*salt=*/std::nullopt);
  ASSERT_THAT(prf_params, IsOk());
  absl::StatusOr<AesGcmParameters> derived_params =
      AesGcmParameters::Builder()
          .SetKeySizeInBytes(16)
          .SetIvSizeInBytes(12)
          .SetTagSizeInBytes(16)
          .SetVariant(AesGcmParameters::Variant::kTink)
          .Build();
  ASSERT_THAT(derived_params, IsOk());
  absl::StatusOr<PrfBasedKeyDerivationParameters> params =
      PrfBasedKeyDerivationParameters::Builder()
          .SetPrfParameters(*prf_params)
          .SetDerivedKeyParameters(*derived_params)
          .Build();
  ASSERT_THAT(params, IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<KeysetDeriver>(TestingServerConfig()),
              IsOk());
}

TEST(TestingServerConfigTest, GetKmsAeadPrimitive) {
  // Initialize TestingServerConfig() first so AeadConfig::Register() runs
  // before FakeKmsClient::CreateFakeKeyUri() generates a key in the global
  // registry.
  const crypto::tink::Configuration& config = TestingServerConfig();
  ASSERT_THAT(
      FakeKmsClient::RegisterNewClient(/*key_uri=*/"", /*credentials_path=*/""),
      IsOk());
  absl::StatusOr<std::string> key_uri = FakeKmsClient::CreateFakeKeyUri();
  ASSERT_THAT(key_uri, IsOk());

  absl::StatusOr<LegacyKmsAeadParameters> params =
      LegacyKmsAeadParameters::Create(*key_uri,
                                      LegacyKmsAeadParameters::Variant::kTink);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<Aead>(config), IsOk());
}

TEST(TestingServerConfigTest, GetJwtMacPrimitive) {
  absl::StatusOr<JwtHmacParameters> params = JwtHmacParameters::Create(
      /*key_size_in_bytes=*/32, JwtHmacParameters::KidStrategy::kIgnored,
      JwtHmacParameters::Algorithm::kHs256);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<JwtMac>(TestingServerConfig()), IsOk());
}

TEST(TestingServerConfigTest, GetJwtSignaturePrimitives) {
  absl::StatusOr<JwtEcdsaParameters> params =
      JwtEcdsaParameters::Create(JwtEcdsaParameters::KidStrategy::kIgnored,
                                 JwtEcdsaParameters::Algorithm::kEs256);
  ASSERT_THAT(params, IsOk());
  absl::StatusOr<std::unique_ptr<KeysetHandle>> handle =
      KeysetHandle::GenerateNewFromParameters(*params,
                                              TestingServerKeyGenConfig());
  ASSERT_THAT(handle, IsOk());
  EXPECT_THAT((*handle)->GetPrimitive<JwtPublicKeySign>(TestingServerConfig()),
              IsOk());

  absl::StatusOr<std::unique_ptr<KeysetHandle>> public_handle =
      (*handle)->GetPublicKeysetHandle(TestingServerKeyGenConfig());
  ASSERT_THAT(public_handle, IsOk());
  EXPECT_THAT(
      (*public_handle)->GetPrimitive<JwtPublicKeyVerify>(TestingServerConfig()),
      IsOk());
}

}  // namespace
}  // namespace tink_testing_api
