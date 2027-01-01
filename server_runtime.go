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

package idpd

import (
	"context"
	"log/slog"
	"net/netip"
	"net/url"

	"github.com/tdrn-org/go-httpserver"
	"github.com/tdrn-org/idpd/internal/data"
	"github.com/tdrn-org/idpd/internal/domain"
	"github.com/tdrn-org/idpd/internal/geoip"
	"github.com/tdrn-org/idpd/internal/scheme"
	"github.com/tdrn-org/idpd/internal/userstore/demo"
	"github.com/tdrn-org/idpd/internal/web"
)

func (s *Server) runtime() *serverRuntime {
	return &serverRuntime{server: s}
}

type serverRuntime struct {
	server *Server
}

func (runtime *serverRuntime) BaseURL() *url.URL {
	return runtime.server.baseURL
}

func (runtime *serverRuntime) SessionCookie() *httpserver.CookieHandler {
	return runtime.server.sessionCookie
}

func (runtime *serverRuntime) LoginURL(id string) *url.URL {
	return web.LoginURL(runtime.server.baseURL, id)
}

func (runtime *serverRuntime) VerifyURL(id string) *url.URL {
	return web.VerifyURL(runtime.server.baseURL, id)
}

func (runtime *serverRuntime) ExternalAddressURL(address netip.Addr) *url.URL {
	return geoip.AddressURL(runtime.server.cfg.GeoIP.AddressURLTemplate, address)
}

func (runtime *serverRuntime) ExternalLocationURL(lat, lng float64) *url.URL {
	return geoip.LocationURL(runtime.server.cfg.GeoIP.LocationURLTemplate, lat, lng)
}

func (runtime *serverRuntime) DataStore() *data.Store {
	return runtime.server.dataStore
}

func (runtime *serverRuntime) UserStore() domain.UserStore {
	return runtime.server.users
}

func (runtime *serverRuntime) DemoUser() *domain.User {
	if runtime.server.users.Type() != demo.Type {
		return nil
	}
	user, _ := runtime.server.users.LookupUser(context.Background(), "")
	return user
}

func (runtime *serverRuntime) AuditLog() domain.AuditLog {
	return runtime.server.auditLog
}

func (runtime *serverRuntime) GetHandler(name scheme.Name) scheme.Handler {
	return runtime.server.schemeHandlers[scheme.Name(name)]
}

func (runtime *serverRuntime) GetVerificationHandlerRegistry() domain.VerificationHandlerRegistry {
	return runtime.server.verificationHandlers
}

func (runtime *serverRuntime) Logger() *slog.Logger {
	return runtime.server.logger
}

func (runtime *serverRuntime) Ping(ctx context.Context) error {
	return runtime.server.Ping(ctx)
}
