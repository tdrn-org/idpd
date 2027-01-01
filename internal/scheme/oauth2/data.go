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

package oauth2

import (
	"context"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/tdrn-org/go-database"
	"github.com/tdrn-org/idpd/internal/crypto"
	"github.com/tdrn-org/idpd/internal/scheme/oauth2/model"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

func (h *Handler) activeSigningKey(ctx context.Context, algorithm jose.SignatureAlgorithm) (*crypto.JoseSigningKey, error) {
	var signingKey *crypto.JoseSigningKey
	err := h.runtime.DataStore().Atomic(ctx, func(txCtx context.Context, tx *database.Tx) error {
		deleteBefore := tx.Now().Add(-time.Duration(h.cfg.SigningKeyLifetime))
		err := model.DeleteSigningKeyByCreateTime(txCtx, tx, deleteBefore)
		if err != nil {
			return err
		}
		inactiveBefore := tx.Now().Add(-time.Duration(h.cfg.SigningKeyRotation))
		k, err := model.SelectSigningKeyByAlgorithm(txCtx, tx, algorithm)
		if err != nil {
			return err
		}
		if k == nil || database.DB2Time(k.CreateTime).Before(inactiveBefore) {
			signingKey, err := crypto.NewSigningKey(algorithm)
			if err != nil {
				return err
			}
			k, err = model.InsertSigningKey(txCtx, tx, signingKey)
			if err != nil {
				return err
			}
		}
		signingKey, err = k.ToJoseSigningKey()
		return err
	})
	return signingKey, err
}

func (h *Handler) createAuthRequest(ctx context.Context, oidcAuthRequest *oidc.AuthRequest, idTokenHintUserID string) (*opAuthRequest, error) {
	var authRequest *opAuthRequest
	err := h.runtime.DataStore().Atomic(ctx, func(txCtx context.Context, tx *database.Tx) error {
		userSessionRequest, err := h.runtime.DataStore().CreateUserSessionRequest(txCtx, h.Name().String(), idTokenHintUserID, strongVerification(oidcAuthRequest), h.runtime.DemoUser())
		if err != nil {
			return err
		}
		r, err := model.InsertAuthRequest(txCtx, tx, userSessionRequest, oidcAuthRequest)
		if err != nil {
			return err
		}
		authRequest = &opAuthRequest{
			authRequest:        r,
			userSessionRequest: userSessionRequest,
			oidcAuthRequest:    oidcAuthRequest,
		}
		return nil
	})
	return authRequest, err
}

func (h *Handler) getAuthRequest(ctx context.Context, id string) (*opAuthRequest, error) {
	var authRequest *opAuthRequest
	err := h.runtime.DataStore().Atomic(ctx, func(txCtx context.Context, tx *database.Tx) error {
		r, oidcAuthRequest, err := model.SelectAuthRequestByID(txCtx, tx, id)
		if err != nil {
			return err
		}
		userSessionRequest, err := h.runtime.DataStore().GetUserSessionRequest(txCtx, r.ID)
		if err != nil {
			return err
		}
		if userSessionRequest == nil {
			return ErrUnknownAuthRequest
		}
		authRequest = &opAuthRequest{
			authRequest:        r,
			userSessionRequest: userSessionRequest,
			oidcAuthRequest:    oidcAuthRequest,
		}
		return nil
	})
	return authRequest, err
}

func (h *Handler) getAuthRequestByCode(ctx context.Context, code string) (*opAuthRequest, error) {
	var authRequest *opAuthRequest
	err := h.runtime.DataStore().Atomic(ctx, func(txCtx context.Context, tx *database.Tx) error {
		r, oidcAuthRequest, err := model.SelectAuthRequestByCode(txCtx, tx, code)
		if err != nil {
			return err
		}
		userSessionRequest, err := h.runtime.DataStore().GetUserSessionRequest(txCtx, r.ID)
		if err != nil {
			return err
		}
		if userSessionRequest == nil {
			return ErrUnknownAuthRequest
		}
		authRequest = &opAuthRequest{
			authRequest:        r,
			userSessionRequest: userSessionRequest,
			oidcAuthRequest:    oidcAuthRequest,
		}
		return nil
	})
	return authRequest, err
}

func (h *Handler) createTokenFromAuthRequest(ctx context.Context, request *opAuthRequest) (string, time.Time, error) {
	var tokenID string
	var tokenExpiryTime time.Time
	err := h.runtime.DataStore().Atomic(ctx, func(txCtx context.Context, tx *database.Tx) error {
		t, err := model.InsertTokenFromAuthRequest(txCtx, tx, request, time.Duration(h.cfg.AccessTokenLifetime))
		if err != nil {
			return err
		}
		tokenID = t.ID
		tokenExpiryTime = database.DB2Time(t.ExpiryTime)
		return err
	})
	return tokenID, tokenExpiryTime, err
}

func (h *Handler) createTokenAndRefreshTokenFromAuthRequest(ctx context.Context, request *opAuthRequest, currentRefreshTokenID string) (string, string, time.Time, error) {
	var tokenID string
	var refreshTokenID string
	var tokenExpiryTime time.Time
	err := h.runtime.DataStore().Atomic(ctx, func(txCtx context.Context, tx *database.Tx) error {
		if refreshTokenID != "" {
			err := model.DeleteRefreshTokenByID(txCtx, tx, currentRefreshTokenID)
			if err != nil {
				return err
			}
		}
		t, err := model.InsertTokenFromAuthRequest(txCtx, tx, request, time.Duration(h.cfg.AccessTokenLifetime))
		if err != nil {
			return err
		}
		r, err := model.InsertRefreshToken(txCtx, tx, t.ID, time.Duration(h.cfg.RefreshTokenLifetime))
		if err != nil {
			return err
		}
		tokenID = t.ID
		refreshTokenID = r.ID
		tokenExpiryTime = database.DB2Time(t.ExpiryTime)
		return err
	})
	return tokenID, refreshTokenID, tokenExpiryTime, err
}
