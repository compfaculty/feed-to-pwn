package intel

type ReconInput struct {
	CVEID               string            `json:"cve_id"`
	Title               string            `json:"title"`
	Description         string            `json:"description"`
	PublishedAt         string            `json:"published_at"`
	DetailURL           string            `json:"detail_url"`
	Vendor              string            `json:"vendor,omitempty"`
	Product             string            `json:"product,omitempty"`
	AffectedVersions    []string          `json:"affected_versions,omitempty"`
	Protocols           []string          `json:"protocols,omitempty"`
	Ports               []int             `json:"ports,omitempty"`
	ServiceFingerprints []string          `json:"service_fingerprints,omitempty"`
	VulnType            string            `json:"vuln_type,omitempty"`
	AttackVector        string            `json:"attack_vector,omitempty"`
	References          []string          `json:"references,omitempty"`
	RawSignals          map[string]string `json:"raw_signals,omitempty"`
}

