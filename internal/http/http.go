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

package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

const ResponseOK string = "Ok"

func SendApplicationJSONResponse(logger *slog.Logger, w http.ResponseWriter, r *http.Request, status int, content any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	err := json.NewEncoder(w).Encode(content)
	if err != nil {
		logger.Error("failed to send 'application/json' response", slog.String("path", r.URL.Path), slog.String("method", r.Method), slog.Any("err", err))
	}
}

func SendPlainTextResponse(logger *slog.Logger, w http.ResponseWriter, r *http.Request, status int, content string) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(status)
	_, err := w.Write([]byte(content))
	if err != nil {
		logger.Error("failed to send 'text/plain' response", slog.String("path", r.URL.Path), slog.String("method", r.Method), slog.Any("err", err))
	}
}

func SendError(logger *slog.Logger, w http.ResponseWriter, r *http.Request, status int, cause error) {
	if cause != nil {
		logger.Error("http handler failure", slog.String("path", r.URL.Path), slog.String("method", r.Method), slog.Any("err", cause))
	}
	http.Error(w, http.StatusText(status), status)
}

func GetQueryParams(r *http.Request, keys ...string) ([]string, error) {
	values := make([]string, 0, len(keys))
	paramErrs := make([]error, 0, len(keys))
	query := r.URL.Query()
	for _, key := range keys {
		value := query.Get(key)
		values = append(values, value)
		if value == "" {
			paramErrs = append(paramErrs, fmt.Errorf("query parameter '%s' not set", key))
		}
	}
	return values, errors.Join(paramErrs...)
}

func DecodeApplicationJSONRequest(r *http.Request, v any) error {
	err := json.NewDecoder(r.Body).Decode(v)
	if err != nil {
		return fmt.Errorf("failed to decode JSON request body (cause: %w)", err)
	}
	return nil
}
