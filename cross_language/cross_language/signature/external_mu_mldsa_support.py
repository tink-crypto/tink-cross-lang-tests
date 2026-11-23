# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Determines which languages support External Mu ML-DSA (Prehash, SignPrehash).

C++, Go and Python always support External Mu ML-DSA. Java only supports it
with a Conscrypt version which provides External Mu ML-DSA, including the
SHAKE256-512 digest. The released Conscrypt versions, which the open-source
build of the Java testing server uses, don't provide it yet (b/458349867), while
the Conscrypt version in Google's internal build does. Hence, whether Java
supports External Mu ML-DSA depends on the build, and is determined at runtime.
Once a Conscrypt release supports External Mu ML-DSA, Java can be treated like
the other languages.
"""

from collections.abc import Sequence
import functools

import tink

from cross_language.signature import mldsa_keys
from cross_language.util import _primitives
from cross_language.util import testing_servers

_ALWAYS_SUPPORTED_LANGUAGES = ('cc', 'go', 'python')


@functools.cache
def _java_supports_external_mu_mldsa() -> bool:
  """Returns whether the Java testing server supports External Mu ML-DSA.

  Java is considered to support External Mu ML-DSA if it can create a Prehash
  for an External Mu ML-DSA key; any failure is treated as missing support.

  Must be called after the testing servers are started.
  """
  key = next(mldsa_keys.external_mu_mldsa_private_keys())
  public_keyset = testing_servers.public_keyset(
      'cc', key.as_serialized_keyset()
  )
  try:
    testing_servers.remote_primitive('java', public_keyset, _primitives.Prehash)
    return True
  except tink.TinkError:
    return False


def supported_languages() -> Sequence[str]:
  """Returns the languages which support External Mu ML-DSA."""
  if _java_supports_external_mu_mldsa():
    return _ALWAYS_SUPPORTED_LANGUAGES + ('java',)
  return _ALWAYS_SUPPORTED_LANGUAGES


def unsupported_languages() -> Sequence[str]:
  """Returns the languages which do not support External Mu ML-DSA."""
  if _java_supports_external_mu_mldsa():
    return ()
  return ('java',)
