package main

/*
 * AWS SSO CLI
 * Copyright (c) 2021-2025 Aaron Turner  <synfinatic at gmail dot com>
 *
 * This program is free software: you can redistribute it
 * and/or modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or with the authors permission any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

import (
	"fmt"
	"time"

	"github.com/synfinatic/aws-sso-cli/internal/sso"
	"github.com/synfinatic/aws-sso-cli/internal/storage"
)

type StatusCmd struct{}

// AfterApply determines if SSO auth token is required
func (s StatusCmd) AfterApply(runCtx *RunContext) error {
	runCtx.Auth = AUTH_SKIP
	return nil
}

func (cc *StatusCmd) Run(ctx *RunContext) error {
	if AwsSSO == nil {
		s, err := ctx.Settings.GetSelectedSSO(ctx.Cli.SSO)
		if err != nil {
			return fmt.Errorf("unable to select SSO: %s", err.Error())
		}
		AwsSSO = sso.NewAWSSSO(s, ctx.Store)
	}

	token := storage.CreateTokenResponse{}
	err := ctx.Store.GetCreateTokenResponse(AwsSSO.StoreKey(), &token)
	if err != nil {
		fmt.Println("No SSO authentication token found")
		return nil
	}

	// Check if token is expired
	now := time.Now()
	expiryTime := time.Unix(token.ExpiresAt, 0)

	if token.Expired() {
		fmt.Printf("SSO authentication token has expired at %s\n", 
			expiryTime.Format("Mon Jan 2 15:04:05 -0700 MST 2006"))
		return nil
	}

	// Token is valid - check if it expires soon (< 30 minutes)
	timeUntilExpiry := expiryTime.Sub(now)
	if timeUntilExpiry < 30*time.Minute {
		fmt.Printf("SSO authentication token is valid but expires soon at %s (in %s)\n",
			expiryTime.Format("Mon Jan 2 15:04:05 -0700 MST 2006"),
			formatDuration(timeUntilExpiry))
	} else {
		fmt.Printf("SSO authentication token is valid and expires at %s (in %s)\n",
			expiryTime.Format("Mon Jan 2 15:04:05 -0700 MST 2006"),
			formatDuration(timeUntilExpiry))
	}

	return nil
}

// formatDuration formats a duration in a human-readable way
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	}
	if d < time.Hour {
		minutes := int(d.Minutes())
		seconds := int(d.Seconds()) - minutes*60
		if seconds == 0 {
			return fmt.Sprintf("%d minutes", minutes)
		}
		return fmt.Sprintf("%d minutes, %d seconds", minutes, seconds)
	}
	hours := int(d.Hours())
	minutes := int(d.Minutes()) - hours*60
	if minutes == 0 {
		return fmt.Sprintf("%d hours", hours)
	}
	return fmt.Sprintf("%d hours, %d minutes", hours, minutes)
}
