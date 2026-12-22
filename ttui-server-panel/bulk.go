package main

import (
	"errors"
	"slices"
	"strconv"
	"time"
)

func bulkClientUpdate(action string, input func(string) string) (func(*client) bool, error) {
	switch action {
	case "enable", "disable":
		return func(c *client) bool {
			enabled := action == "enable"
			changed := c.Enabled != enabled
			c.Enabled = enabled
			return changed
		}, nil
	case "expiry":
		var expiry time.Time
		if value := input("bulk_expiry"); value != "" {
			var err error
			expiry, err = time.Parse("2006-01-02T15:04", value)
			if err != nil || expiry.Year() < 2000 {
				return nil, errors.New("Enter a valid expiry date in UTC.")
			}
		}
		return func(c *client) bool {
			changed := !c.ExpiresAt.Equal(expiry)
			c.ExpiresAt = expiry
			return changed
		}, nil
	case "quota":
		quota, err := strconv.ParseUint(input("bulk_quota"), 10, 53)
		if err != nil {
			return nil, errors.New("Enter a valid traffic limit in bytes.")
		}
		return func(c *client) bool { changed := c.QuotaBytes != quota; c.QuotaBytes = quota; return changed }, nil
	case "max-http2":
		native, err := strconv.ParseUint(input("bulk_http2"), 10, 32)
		if err != nil {
			return nil, errors.New("Enter a valid HTTP/2 connection limit.")
		}
		return func(c *client) bool {
			changed := c.MaxHTTP2 != uint32(native)
			c.MaxHTTP2 = uint32(native)
			return changed
		}, nil
	case "tags":
		tags, err := parseTags(input("bulk_tags"))
		if err != nil {
			return nil, err
		}
		return func(c *client) bool { changed := !slices.Equal(c.Tags, tags); c.Tags = tags; return changed }, nil
	}
	return nil, nil
}
