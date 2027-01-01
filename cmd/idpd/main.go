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

package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/tdrn-org/go-log"
	"github.com/tdrn-org/idpd"
)

func main() {
	cmd := os.Args[0]
	cmdArgs := os.Args[1:]
	log.InitFromFlags(cmdArgs, nil)
	slog.Debug("running "+cmd+" command", slog.Any("args", cmdArgs))
	err := idpd.RunArgs(context.Background(), cmdArgs)
	if err != nil {
		slog.Error(cmd+" command failure", slog.Any("err", err))
		os.Exit(1)
	}
}
