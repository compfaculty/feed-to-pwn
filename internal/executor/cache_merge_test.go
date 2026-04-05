package executor

import (
	"bytes"
	"context"
	"testing"
)

type fakeCache struct {
	get func(ctx context.Context, ip string, ports []int) (map[int]ServiceSnapshot, []int, error)
	put func(ctx context.Context, snap ServiceSnapshot) error
}

func (f *fakeCache) GetFresh(ctx context.Context, ip string, ports []int) (map[int]ServiceSnapshot, []int, error) {
	if f.get != nil {
		return f.get(ctx, ip, ports)
	}
	return nil, ports, nil
}

func (f *fakeCache) Put(ctx context.Context, snap ServiceSnapshot) error {
	if f.put != nil {
		return f.put(ctx, snap)
	}
	return nil
}

func TestPartitionHttpxUsesCacheURL(t *testing.T) {
	ctx := context.Background()
	fc := &fakeCache{
		get: func(ctx context.Context, ip string, ports []int) (map[int]ServiceSnapshot, []int, error) {
			return map[int]ServiceSnapshot{443: {IP: ip, Port: 443, URL: "https://10.0.0.5/"}}, nil, nil
		},
	}
	probe, urls := partitionHttpxTargets(ctx, []string{"10.0.0.5:443"}, fc)
	if len(probe) != 0 {
		t.Fatalf("probe: %v", probe)
	}
	if len(urls) != 1 || urls[0] != "https://10.0.0.5/" {
		t.Fatalf("urls: %v", urls)
	}
}

func TestMergeMasscanStdout(t *testing.T) {
	synth := [][]byte{[]byte(`{"ip":"10.0.0.1","ports":[{"port":443}]}`)}
	live := []byte(`{"ip":"10.0.0.2","ports":[{"port":80}]}`)
	out := mergeMasscanStdout(synth, live)
	if !bytes.Contains(out, []byte("10.0.0.1")) || !bytes.Contains(out, []byte("10.0.0.2")) {
		t.Fatalf("merge: %s", out)
	}
}
