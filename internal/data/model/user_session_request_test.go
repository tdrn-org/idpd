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

package model_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tdrn-org/go-database"
	"github.com/tdrn-org/idpd/internal/data/model"
	"github.com/tdrn-org/idpd/internal/domain"
)

func TestUserSessionRequest(t *testing.T) {
	driver := newTestDB(t)

	userSessionRequest := &domain.UserSessionRequest{
		IC: newNoopIntegrityContext(),
		AuthInfo: domain.UserSessionRequestAuthInfo{
			Handler: t.Name(),
		},
	}

	// Insert
	var r1 *model.UserSessionRequest
	runInTx(t, driver, func(ctx context.Context, tx *database.Tx) {
		r, err := model.InsertUserSessionRequest(ctx, tx, userSessionRequest, time.Hour)
		require.NoError(t, err)
		require.NotNil(t, r)
		r1 = r
	})

	// Select
	var r2 *model.UserSessionRequest
	runInTx(t, driver, func(ctx context.Context, tx *database.Tx) {
		r, err := model.SelectUserSessionRequestByID(ctx, tx, r1.ID)
		require.NoError(t, err)
		require.Equal(t, r1, r)
		r2 = r
	})
	_ = r2
}
