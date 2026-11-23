// Copyright 2026 Google LLC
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

import com.google.crypto.tink.Prehash;
import com.google.crypto.tink.SignPrehash;
import com.google.crypto.tink.signature.SignatureConfig2026;
import com.google.crypto.tink.testing.proto.ComputeChunkedPrehashRequest;
import com.google.crypto.tink.testing.proto.ComputeChunkedPrehashResponse;
import com.google.crypto.tink.testing.proto.ComputePrehashRequest;
import com.google.crypto.tink.testing.proto.ComputePrehashResponse;
import com.google.crypto.tink.testing.proto.CreationRequest;
import com.google.crypto.tink.testing.proto.CreationResponse;
import com.google.crypto.tink.testing.proto.SignPrehashGrpc.SignPrehashImplBase;
import com.google.crypto.tink.testing.proto.SignPrehashRequest;
import com.google.crypto.tink.testing.proto.SignPrehashResponse;
import com.google.protobuf.ByteString;
import io.grpc.stub.StreamObserver;
import java.security.GeneralSecurityException;

/** Implements a gRPC SignPrehash Testing service. */
public final class SignPrehashServiceImpl extends SignPrehashImplBase {

  public SignPrehashServiceImpl() throws GeneralSecurityException {}

  @Override
  public void createPrehash(
      CreationRequest request, StreamObserver<CreationResponse> responseObserver) {
    Util.createPrimitiveForRpc(request, responseObserver, Prehash.class, SignatureConfig2026.get());
  }

  @Override
  public void createPrehashSigner(
      CreationRequest request, StreamObserver<CreationResponse> responseObserver) {
    Util.createPrimitiveForRpc(
        request, responseObserver, SignPrehash.class, SignatureConfig2026.get());
  }

  @Override
  public void computePrehash(
      ComputePrehashRequest request,
      StreamObserver<ComputePrehashResponse> responseObserver) {
    responseObserver.onNext(computePrehash(request));
    responseObserver.onCompleted();
  }

  private ComputePrehashResponse computePrehash(ComputePrehashRequest request) {
    try {
      Prehash prehash =
          Util.parseBinaryProtoKeyset(request.getPublicAnnotatedKeyset(), SignatureConfig2026.get())
              .getPrimitive(SignatureConfig2026.get(), Prehash.class);
      byte[] prehashValue = prehash.compute(request.getData().toByteArray());
      return ComputePrehashResponse.newBuilder()
          .setPrehash(ByteString.copyFrom(prehashValue))
          .build();
    } catch (GeneralSecurityException e) {
      return ComputePrehashResponse.newBuilder().setErr(e.toString()).build();
    }
  }

  @Override
  public void signPrehash(
      SignPrehashRequest request,
      StreamObserver<SignPrehashResponse> responseObserver) {
    responseObserver.onNext(signPrehash(request));
    responseObserver.onCompleted();
  }

  private SignPrehashResponse signPrehash(SignPrehashRequest request) {
    try {
      SignPrehash signer =
          Util.parseBinaryProtoKeyset(
                  request.getPrivateAnnotatedKeyset(), SignatureConfig2026.get())
              .getPrimitive(SignatureConfig2026.get(), SignPrehash.class);
      byte[] signatureValue = signer.sign(request.getPrehash().toByteArray());
      return SignPrehashResponse.newBuilder()
          .setSignature(ByteString.copyFrom(signatureValue))
          .build();
    } catch (GeneralSecurityException e) {
      return SignPrehashResponse.newBuilder().setErr(e.toString()).build();
    }
  }

  @Override
  public void createChunkedPrehash(
      CreationRequest request, StreamObserver<CreationResponse> responseObserver) {
    responseObserver.onNext(
        CreationResponse.newBuilder().setErr("Unimplemented in Java").build());
    responseObserver.onCompleted();
  }

  @Override
  public void computeChunkedPrehash(
      ComputeChunkedPrehashRequest request,
      StreamObserver<ComputeChunkedPrehashResponse> responseObserver) {
    responseObserver.onNext(
        ComputeChunkedPrehashResponse.newBuilder().setErr("Unimplemented in Java").build());
    responseObserver.onCompleted();
  }
}
