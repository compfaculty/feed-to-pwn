package worker

import (
	"context"
	"net"
	"time"

	"feed-to-pwn/internal/executor"
	"feed-to-pwn/internal/storage"
)

// StoreServiceCache implements executor.ServiceCache backed by SQLite.
type StoreServiceCache struct {
	Store *storage.Store
	TTL   time.Duration
}

// NewStoreServiceCache returns nil if store is nil or ttl <= 0.
func NewStoreServiceCache(st *storage.Store, ttl time.Duration) executor.ServiceCache {
	if st == nil || ttl <= 0 {
		return nil
	}
	return &StoreServiceCache{Store: st, TTL: ttl}
}

func canonIP(s string) string {
	if s == "" {
		return s
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return s
}

func (c *StoreServiceCache) GetFresh(ctx context.Context, ip string, ports []int) (map[int]executor.ServiceSnapshot, []int, error) {
	ip = canonIP(ip)
	freshRows, missing, err := c.Store.GetFreshPorts(ctx, ip, ports, c.TTL)
	if err != nil {
		return nil, nil, err
	}
	out := make(map[int]executor.ServiceSnapshot, len(freshRows))
	for p, row := range freshRows {
		out[p] = executor.ServiceSnapshot{
			IP:           row.IP,
			Port:         row.Port,
			URL:          row.URL,
			Title:        row.Title,
			Server:       row.Server,
			MetadataJSON: row.MetadataJSON,
		}
	}
	return out, missing, nil
}

func (c *StoreServiceCache) Put(ctx context.Context, snap executor.ServiceSnapshot) error {
	ip := canonIP(snap.IP)
	return c.Store.UpsertHostService(ctx, ip, snap.Port, "", snap.Title, snap.Server, snap.URL, snap.MetadataJSON)
}
