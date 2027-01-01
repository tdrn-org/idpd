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

package web

import "net/url"

const loginEndpoint string = "/login"
const verifyEndpoint string = "/verify"

func LoginURL(baseURL *url.URL, id string) *url.URL {
	return baseURL.JoinPath(loginEndpoint, id)
}

func VerifyURL(baseURL *url.URL, id string) *url.URL {
	return baseURL.JoinPath(verifyEndpoint, id)
}
