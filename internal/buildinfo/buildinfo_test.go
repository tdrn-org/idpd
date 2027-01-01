/*
 * Copyright (c) 2025-2027 Holger de Carne
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package buildinfo_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tdrn-org/idpd/internal/buildinfo"
)

func TestCmd(t *testing.T) {
	require.NotEmpty(t, buildinfo.Cmd())
}

func TestVersion(t *testing.T) {
	require.NotEmpty(t, buildinfo.Version())
}

func TestTimestamp(t *testing.T) {
	require.NotEmpty(t, buildinfo.Timestamp())
}

func TestFullVersion(t *testing.T) {
	require.Regexp(t, "^.* version .* \\(.*\\) .*/.*$", buildinfo.FullVersion())
}

func TestExtended(t *testing.T) {
	require.Regexp(t, "^Build toolchain ", buildinfo.Extended())
}
