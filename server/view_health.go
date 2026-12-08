//
// Copyright (c) SAS Institute Inc.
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

package server

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/sassoftware/relic/v8/internal/zhttp"
)

var (
	metricTokenCheckErrors = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "token_check_sequential_errors",
			Help: "Number of sequential errors seen while checking the token's status",
		},
		[]string{"token"},
	)
)

func (s *Server) startHealthCheck() {
	for name, token := range s.tokens {
		metric := metricTokenCheckErrors.WithLabelValues(name)
		s.checks.Add(zhttp.Check{
			Name:     "token:" + name,
			Timeout:  time.Second * time.Duration(s.Config.Server.TokenCheckTimeout),
			Interval: time.Second * time.Duration(s.Config.Server.TokenCheckInterval),
			Failures: s.Config.Server.TokenCheckFailures,
			Callback: func(ctx context.Context) error {
				err := token.Ping(ctx)
				if err != nil {
					metric.Add(1)
				} else {
					metric.Set(0)
				}
				return err
			},
		})
	}
}
